# Zero Protocol v3.0: Node Installation & Mix Node Configuration Guide

> **Target Audience:** Network Operators, Systems Engineers, and Privacy Node Runners.  
> **Protocol Reference:** Zero Protocol v3.0 (`0.1.0-alpha.1`) | ADRs 0001–0017 | Architecture §1–§18  
> **Supported OS:** Linux (Debian 12+, Ubuntu 22.04+, RHEL 9+, Arch), macOS 13+, Windows Server 2022+

---

## Table of Contents

1. [Architecture & Node Roles Overview](#1-architecture--node-roles-overview)
2. [Hardware, OS & Network Prerequisites](#2-hardware-os--network-prerequisites)
3. [Building the Binary from Source](#3-building-the-binary-from-source)
4. [Universal Node Installation (`zero node install`)](#4-universal-node-installation-zero-node-install)
5. [Deep Dive: Configuring a High-Assurance Mix Node](#5-deep-dive-configuring-a-high-assurance-mix-node)
   - [5.1 Mix Node Operational Mechanics](#51-mix-node-operational-mechanics)
   - [5.2 Complete `node.toml` Reference](#52-complete-nodetoml-reference)
   - [5.3 Poisson Delay & Traffic Shaping Configuration](#53-poisson-delay--traffic-shaping-configuration)
   - [5.4 Linux Kernel & Network Tuning (`sysctl`)](#54-linux-kernel--network-tuning-sysctl)
   - [5.5 Systemd Service & Automated Lifecycle Management](#55-systemd-service--automated-lifecycle-management)
6. [Cryptographic Identity & Key Management](#6-cryptographic-identity--key-management)
   - [6.1 Dual Post-Quantum & Classical Keypairs](#61-dual-post-quantum--classical-keypairs)
   - [6.2 Key Protection at Rest (`key_protect` / Argon2id)](#62-key-protection-at-rest-key_protect--argon2id)
7. [Directory Authority Registration & Consensus Lifecycle](#7-directory-authority-registration--consensus-lifecycle)
8. [Observability, Prometheus Monitoring & Health Checks](#8-observability-prometheus-monitoring--health-checks)
9. [Multi-Node Deployment & Upgrades (`deploy_nodes.sh`)](#9-multi-node-deployment--upgrades-deploy_nodessh)
10. [Troubleshooting, Diagnostics & Recovery](#10-troubleshooting-diagnostics--recovery)

---

## 1. Architecture & Node Roles Overview

Zero Protocol v3.0 is a decentralized, post-quantum onion-routing and mixnet protocol. The network is built on **4 routing node roles** along with Directory Authorities:

```
                  ┌─────────────────────────────────────────────────────────────────┐
                  │                 Directory Authorities (k-of-n)                  │
                  │   Consensus Voting (60 min) · Shared Randomness · JCS (RFC 8785) │
                  └───────────────┬─────────────────┬─────────────────┬─────────────┘
                                  │                 │                 │
    ┌─────────────────────────────┴─────────────────┼─────────────────┴────────────────────────────┐
    ▼                                               ▼                                              ▼
┌──────────────┐                             ┌──────────────┐   ┌──────────────┐            ┌──────────────┐
│  Guard Node  │ ──────────────────────────► │  Mix Node 1  │──►│  Mix Node 2  │ ─────────► │  Exit Node   │
│  (Hop 1)     │                             │  (Hop 2)     │   │  (Hop 3)     │            │  (Hop 4)     │
├──────────────┤                             ├──────────────┤   ├──────────────┤            ├──────────────┤
│ Observes:    │                             │ Observes:    │   │ Observes:    │            │ Observes:    │
│ Client IP    │                             │ Prev/Next IP │   │ Prev/Next IP │            │ Prev IP only │
│ Zero Target  │                             │ Zero Target  │   │ Zero Target  │            │ Target IP    │
│ Fast Forward │                             │ Poisson Exp  │   │ Poisson Exp  │            │ Cleansed Egress│
└──────────────┘                             └──────────────┘   └──────────────┘            └──────────────┘
```

### Node Roles (4 Nodes: Guard, Mix 1, Mix 2, Exit):

| Node Role | Primary Function | Active Privacy Profiles | Key Latency Factor | Compensation Multiplier |
| :--- | :--- | :--- | :--- | :--- |
| **Guard / Entry** (Port 9001) | Ingress point, hop-1 transport adaptation, client replay filter | L1, L2, L3 | Zero delay (Wire-speed) | 1.25× Capacity-based |
| **Mix 1 (Relay / Mix)** (Port 9002) | Intermediate hop, Adiantum forward/backward peel, Poisson batch shuffling | L2 (as single Mix), L3 | Poisson Exp delay ($\mathrm{Exp}(\lambda)$) / Fast forward | 1.35× Mix incentivized |
| **Mix 2 (Mix)** (Port 9003) | Second mix hop for maximum onion depth and loop reflection | L3 (4-hop circuit) | Poisson Exp delay ($\mathrm{Exp}(\lambda)$) | 1.35× Mix incentivized |
| **Exit Node** (Port 9004) | Final peeling, userspace IP egress, TCP MSS clamping (1180B), Safe Exit Firewall | L1, L2, L3 | Upstream egress RTT | 1.50× Risk compensated |
| **DirAuth** | Consensus voting, descriptor validation, shared randomness generation | Infrastructure | 60-minute epochs | Governance |

### Privacy Profiles (L1 to L3):

As mandated by Architecture §12 and ADR 0014, Zero Protocol v3.0 defines exactly **3 canonical privacy profiles (L1 to L3)**:
- **L1 — Fast (2 hops)**: `Client → Guard → Exit` (Low latency, VoIP / Streaming)
- **L2 — Standard (3 hops, Default)**: `Client → Guard → Mix 1 → Exit` (General Web Browsing)
- **L3 — Maximum (4 hops)**: `Client → Guard → Mix 1 → Mix 2 → Exit` (Maximum Onion Protection, Loops & Active Traffic-Analysis Defenses)

---

## 2. Hardware, OS & Network Prerequisites

### 2.1 Recommended Hardware Sizing

| Role | CPU Cores | RAM | Storage (NVMe/SSD) | Network Bandwidth | Public IPv4 / IPv6 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Guard Node** | 4 vCPU (AES-NI) | 4 GB | 40 GB NVMe | 1 Gbps unmetered | 1 Dedicated /32 or /128 |
| **Mix Node 1** | 4 vCPU (AVX2/AES-NI) | 4 GB | 40 GB NVMe | 1 Gbps unmetered | 1 Dedicated /32 or /128 |
| **Mix Node 2** | 4 vCPU (AVX2/AES-NI) | 4 GB | 40 GB NVMe | 1 Gbps unmetered | 1 Dedicated /32 or /128 |
| **Exit Node** | 4–8 vCPU | 8 GB | 80 GB NVMe | 1–10 Gbps unmetered | Clean IP (not flagged) |
| **Directory Authority** | 4 vCPU | 8 GB | 100 GB NVMe | 100 Mbps high SLA | Static IP, multi-jurisdiction |

### 2.2 System & Port Requirements

- **Operating System:** Linux x86_64 or aarch64 (Ubuntu 22.04 LTS, Debian 12, or Rocky Linux 9 recommended).
- **Firewall Ingress Ports (4 Nodes Topology):**
  - `9001/UDP` (Guard Node: `zero-guard`)
  - `9002/UDP` (Mix 1 Node: `zero-mix1`)
  - `9003/UDP` (Mix 2 Node: `zero-mix2`)
  - `9004/UDP` (Exit Node: `zero-exit`)
  - `443/UDP` & `443/TCP` (Transport Morphing / Obfs4 / TLS 1.3 Cover)
  - `9100/TCP` (Prometheus Metrics — **Internal Loopback or VPN Only**)
  - `22/TCP` (SSH Administration)

---

## 3. Building the Binary from Source

### 3.1 Install Toolchain & Dependencies

```bash
# Update system packages
sudo apt update && sudo apt install -y build-essential pkg-config libssl-dev git curl ufw

# Install official Rust toolchain (Rust 2021 edition required)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"

# Verify toolchain
rustc --version # Must be >= 1.75.0
cargo --version
```

### 3.2 Clone & Build Optimized Release Binary

```bash
# Clone the repository
git clone https://github.com/muhammedimrans/Zero_VPN.git zero_protocol
cd zero_protocol

# Compile release binary with full optimizations & native crypto flags
RUSTFLAGS="-C target-cpu=native -C opt-level=3" cargo build --release

# Verify binary integrity
ls -lh target/release/zero
sha256sum target/release/zero

# Install binary to standard system path
sudo cp target/release/zero /usr/local/bin/zero
sudo chmod 755 /usr/local/bin/zero
```

---

## 4. Universal Node Installation (`zero node install`)

Zero Protocol features an automated, hardened installer: `zero node install`.

### 4.1 Running the Automated Installer

```bash
# Example 1: Install as a Mix Node on Port 9003
sudo zero node install --type mix --bind 0.0.0.0:9003

# Example 2: Install as a Guard Node on Port 9001
sudo zero node install --type guard --bind 0.0.0.0:9001

# Example 3: Install as an Exit Node on Port 9004
sudo zero node install --type exit --bind 0.0.0.0:9004
```

### 4.2 What the Installer Executes Automatically:

1. **System User Creation:** Creates a dedicated system user `zero` without shell access (`/usr/sbin/nologin`).
2. **Directory Structure:** Initializes `~/.zero_protocol/` (or `/etc/zero_protocol/`) with `0700` permissions.
3. **Cryptographic Identity Generation:**
   - Ed25519 Signing Keypair (RFC 8032)
   - ML-DSA-65 Post-Quantum Signing Keypair (FIPS 204)
   - X25519 Diffie-Hellman Keypair (RFC 7748)
   - ML-KEM-768 Post-Quantum Key Encapsulation Keypair (FIPS 203)
4. **Key Protection:** Applies Argon2id passphrase encryption if `ZERO_KEY_PASSPHRASE` is set.
5. **Systemd Service Unit:** Generates `/etc/systemd/system/zero-<role>.service` with security sandboxing (`MemoryMax=512M`, `LimitNOFILE=65536`).
6. **Automated Timers:** Installs backup and diagnostic timers (`zero-backup.timer`, `zero-doctor.timer`).

---

## 5. Deep Dive: Configuring a High-Assurance Mix Node

A **Mix Node** is the mathematical core of Zero Protocol's timing-correlation defense. Unlike simple FIFO packet forwarders, a Mix Node disrupts packet arrival-departure correlations.

### 5.1 Mix Node Operational Mechanics

```
Incoming Cell Stream (Bursty) 
           │
           ▼
 ┌─────────────────────────────────────────────────────────────┐
 │ 1. Layer Peeling (Adiantum Wide-Block SPRP)                │
 │    Decrypt 1280B payload using Hop Session Key k_fwd       │
 └──────────────────────────────┬──────────────────────────────┘
                                │
                                ▼
 ┌─────────────────────────────────────────────────────────────┐
 │ 2. Memoryless Poisson Delay Generator (Exp(λ))              │
 │    Draw random hold duration: t_hold = -ln(U) / λ           │
 │    L3 Profile (λ = 1/40 ms): Mean delay = 40 ms             │
 └──────────────────────────────┬──────────────────────────────┘
                                │
                                ▼
 ┌─────────────────────────────────────────────────────────────┐
 │ 3. Randomized Batch Shuffling (mix_local.rs)                │
 │    Accumulate cells until release_at <= Instant::now()      │
 │    Execute Fisher-Yates shuffle on release batch            │
 └──────────────────────────────┬──────────────────────────────┘
                                │
                                ▼
 ┌─────────────────────────────────────────────────────────────┐
 │ 4. Constant-Rate Packet Scheduler (200 cells/sec)           │
 │    Inject RELAY_COVER dummy cells when queue is empty       │
 └──────────────────────────────┬──────────────────────────────┘
                                │
                                ▼
Forwarding to Next Hop (Mix 2 / Exit)
```

### 5.2 Complete `node.toml` Reference

The configuration file resides at `~/.zero_protocol/node.toml` (or `/home/zero/.zero_protocol/node.toml`):

```toml
# =============================================================================
# Zero Protocol v3.0 - Mix Node Configuration (node.toml)
# =============================================================================

[identity]
# Node Role: "mix" | "guard" | "exit" (relay functionality is embedded in mix)
role = "mix"

# Bind address for onion traffic (0.0.0.0 listens on all interfaces)
bind_addr = "0.0.0.0:9003"

# Public routable IP/Port advertised to Directory Authorities via NodeAd.
# If omitted or 0.0.0.0, the node automatically performs STUN public IP discovery.
# announce_addr = "204.168.174.147:9003"

# Dual Signing Public Keys (Generated automatically on first install)
signing_pk = "8480c9df52fa267efff84686618d6753094f513d351caad606cea42a51440c30"
ml_dsa65_pk = "7a3f...1952_bytes_hex...b291"

# X25519 Key Exchange Public Key
x25519_pk = "600eed32a2e20025f7075e58ef6645597582ad5e30cfce017bb92173f6d74469"

# Creation Epoch Timestamp
created_at = 1773489120

[network]
# Directory Authority Cluster URL or In-Network Consensus Seed
dir_url = "https://dirauth.zero.network/v3/consensus"

# Discovery Mode: "dht" (v3.0 standard) | "legacy" (bootstrap seed mode)
directory_mode = "dht"

# Upstream DNS-over-HTTPS servers for background lookups
doh_servers = [
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/dns-query",
    "https://dns.quad9.net/dns-query"
]

[privacy]
# Default operational privacy level for node mixing logic:
# 2 = L2 Standard 3-hop circuit
# 3 = L3 Maximum 4-hop circuit (Mean 40ms Poisson delay + Dummy Cover Loops)
default_level = 3

# Enforce constant-rate link padding (RateLadder Step 1: 200 cells/second)
traffic_shaping = true

# Cover traffic injection rate (packets per minute)
loop_rate_per_min = 4

[security]
# Enable encrypted key store at rest (Argon2id KDF)
key_protection = true

# Replay cache capacity (sliding window entries)
replay_window_size = 65536

# Maximum pending unauthenticated handshake sessions
max_pending_handshakes = 4096

# Handshake timeout in seconds
handshake_ttl_secs = 30

[monitoring]
# In-process Prometheus telemetry server (Binds to loopback only)
enable_metrics = true
monitor_port = 9100

# Log level: "error" | "warn" | "info" | "debug" | "trace"
log_level = "info"
```

### 5.3 Poisson Delay & Traffic Shaping Configuration

To adjust the timing distribution parameters for extreme privacy setups, edit the runtime parameters in `/etc/zero_protocol/env`:

```bash
# /etc/zero_protocol/env

# Set node encryption passphrase
ZERO_KEY_PASSPHRASE="Your-Secure-Random-Passphrase-Here"

# Set mixing profile override (2 = L2 Standard, 3 = L3 Maximum Mixnet)
ZERO_MIX_LEVEL=3

# Set Custom Poisson Lambda (inverse of mean delay in milliseconds)
# Default for L3 is 0.025 (40ms mean delay). Set to 0.010 for 100ms mean delay.
ZERO_POISSON_LAMBDA=0.025

# Max batch holding duration before forced flush (milliseconds)
ZERO_MAX_MIX_DELAY_MS=50

# In-process monitor port
ZERO_MONITOR_PORT=9100
```

### 5.4 Linux Kernel & Network Tuning (`sysctl`)

Mix nodes handle high volumes of concurrent UDP datagrams. Apply high-throughput network buffers to eliminate packet drops:

Create `/etc/sysctl.d/99-zero-mixnode.conf`:

```ini
# Increase socket receive and send buffers for 1320B WireCells
net.core.rmem_max = 67108864
net.core.wmem_max = 67108864
net.core.rmem_default = 33554432
net.core.wmem_default = 33554432

# Increase UDP backlog and network device queue
net.core.netdev_max_backlog = 100000
net.core.somaxconn = 65535

# Enable BBR congestion control and fq queuing
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr

# Increase epoll and file descriptor limits
fs.file-max = 2097152

# Disable ICMP redirects & enable IP forwarding (if routing exit)
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.ip_forward = 1
```

Apply the tuning immediately:
```bash
sudo sysctl --system
```

Set file descriptor limits in `/etc/security/limits.d/99-zero.conf`:
```ini
zero    soft    nofile    65536
zero    hard    nofile    65536
```

### 5.5 Systemd Service & Automated Lifecycle Management

Verify or customize the systemd unit file at `/etc/systemd/system/zero-mix.service`:

```ini
[Unit]
Description=Zero Protocol v3.0 Mix Node
Documentation=https://github.com/muhammedimrans/Zero_VPN
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=zero
Group=zero
WorkingDirectory=/home/zero
EnvironmentFile=-/etc/zero_protocol/env
ExecStart=/usr/local/bin/zero node 0.0.0.0:9003 --type mix --monitor-port 9100
Restart=always
RestartSec=3s
RestartLimitIntervalSec=60s
RestartLimitBurst=5

# Hardened Process Sandboxing
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/home/zero/.zero_protocol
PrivateTmp=true
ProtectKernelTunables=true
ProtectControlGroups=true
MemoryMax=512M
LimitNOFILE=65536
KillMode=mixed
TimeoutStopSec=15

[Install]
WantedBy=multi-user.target
```

Enable and start the service:
```bash
sudo systemctl daemon-reload
sudo systemctl enable zero-mix.service
sudo systemctl start zero-mix.service

# Check real-time service status
sudo systemctl status zero-mix.service
```

---

## 6. Cryptographic Identity & Key Management

### 6.1 Dual Post-Quantum & Classical Keypairs

Every node maintains four independent keypairs stored in `~/.zero_protocol/`:

1. **`node_<port>.key`**: Ed25519 Signing Key (32-byte secret seed).
2. **`node_<port>_mldsa65.key`**: ML-DSA-65 PQ Signing Key (FIPS 204, 32-byte seed / 1952-byte public key).
3. **`node_<port>_x25519.key`**: X25519 Diffie-Hellman Keypair (`<pub_hex>:<priv_hex>`).
4. **`node_<port>_mlkem768.key`**: ML-KEM-768 PQ KEM Keypair (FIPS 203, 1184-byte encapsulation key).

### 6.2 Key Protection at Rest (`key_protect` / Argon2id)

Keys are protected at rest via RFC 9106 Argon2id:

```
┌─────────────────────────────────────────────────────────────────────────┐
│ Encrypted Key Blob Structure (Minimum 61 Bytes)                         │
├──────────────┬──────────────┬──────────────┬──────────────┬─────────────┤
│ Magic (4B)   │ Method (1B)  │ Salt (16B)   │ Nonce (24B)  │ Ciphertext  │
│ 0x5A504B50   │ 0x02 Argon2id│ Random Salt  │ XChaCha Nonce│ + Poly1305  │
└──────────────┴──────────────┴──────────────┴──────────────┴─────────────┘
```

To enable passphrase encryption:
```bash
# Add passphrase to environment file
echo 'ZERO_KEY_PASSPHRASE="your_long_random_passphrase"' | sudo tee -a /etc/zero_protocol/env
sudo chmod 600 /etc/zero_protocol/env
sudo systemctl restart zero-mix
```

---

## 7. Directory Authority Registration & Consensus Lifecycle

When a node starts:

```
                      ┌─────────────────────────────────┐
                      │    1. Local Self-Validation     │
                      │  Verify Keys, Port Bind, Epoch  │
                      └────────────────┬────────────────┘
                                       │
                                       ▼
                      ┌─────────────────────────────────┐
                      │   2. Generate Node Descriptor   │
                      │  ML-DSA-65 + Ed25519 Signatures │
                      └────────────────┬────────────────┘
                                       │
                                       ▼
                      ┌─────────────────────────────────┐
                      │ 3. Publish NodeAd to DirAuths   │
                      │ HTTPS / DHT / In-Network Gossip │
                      └────────────────┬────────────────┘
                                       │
                                       ▼
                      ┌─────────────────────────────────┐
                      │   4. 72-Hour Probation Period   │
                      │  DirAuth Active Bandwidth Probe │
                      └────────────────┬────────────────┘
                                       │
                                       ▼
                      ┌─────────────────────────────────┐
                      │ 5. Full Consensus Inclusion     │
                      │ Eligible for L1-L3 Circuit Path │
                      └─────────────────────────────────┘
```

### Checking Node Registration Status:

```bash
# Run local registration check
zero node register

# Query in-network consensus status for this node
zero daemon --status
```

---

## 8. Observability, Prometheus Monitoring & Health Checks

### 8.1 In-Process Prometheus Endpoint

When started with `--monitor-port 9100`, the node exposes metrics at `http://127.0.0.1:9100/metrics`:

```bash
curl -s http://127.0.0.1:9100/metrics
```

Example output:
```prometheus
# HELP zero_mix_packets_received_total Total packets received at mix socket
# TYPE zero_mix_packets_received_total counter
zero_mix_packets_received_total 1845920

# HELP zero_mix_packets_flushed_total Total packets shuffled and forwarded
# TYPE zero_mix_packets_flushed_total counter
zero_mix_packets_flushed_total 1845890

# HELP zero_mix_queue_depth Current packets held in Poisson delay queue
# TYPE zero_mix_queue_depth gauge
zero_mix_queue_depth 34

# HELP zero_mix_poisson_mean_delay_ms Mean delay observed over last 60s
# TYPE zero_mix_poisson_mean_delay_ms gauge
zero_mix_poisson_mean_delay_ms 39.84

# HELP zero_relay_bytes_transferred_total Total bytes processed
# TYPE zero_relay_bytes_transferred_total counter
zero_relay_bytes_transferred_total 2436614400
```

### 8.2 Prometheus Scraping Configuration

Add to your central Prometheus configuration (`prometheus.yml`):

```yaml
scrape_configs:
  - job_name: "zero_mix_nodes"
    scrape_interval: 15s
    static_configs:
      - targets: ["127.0.0.1:9100"]
        labels:
          role: "mix"
          node_id: "mix-hetzner-01"
```

---

## 9. Multi-Node Deployment & Upgrades (`deploy_nodes.sh`)

For operating multiple VPS nodes (e.g. Guard, Mix 1, Mix 2, Exit), use the automated deployment tool `deploy_nodes.sh`:

```bash
# 1. Edit the node manifest in deploy_nodes.sh
# Format: "IP:SERVICE_NAME:PORT"
NODES=(
  "204.168.195.49:zero-exit:9004"
  "204.168.174.147:zero-mix2:9003"
  "204.168.177.167:zero-mix1:9002"
  "89.167.84.13:zero-guard:9001"
)

# 2. Build the latest release binary locally
cargo build --release

# 3. Execute zero-downtime rolling upgrade across the cluster
./deploy_nodes.sh
```

---

## 10. Troubleshooting, Diagnostics & Recovery

### 10.1 Diagnostic Commands

```bash
# Check if the UDP port is actively listening
sudo ss -ulnp | grep 9003

# Inspect real-time logs
sudo journalctl -u zero-mix -f -n 50

# Run automated node health diagnostic
zero doctor

# Verify network connectivity & pluggable transport self-test
zero transport
```

### 10.2 Common Issues & Resolutions

| Symptom | Probable Cause | Action |
| :--- | :--- | :--- |
| `Failed to bind 0.0.0.0:9003: Address already in use` | Another process is holding UDP port 9003 | Run `sudo lsof -i UDP:9003` and terminate the conflicting process. |
| `FATAL: Ed25519 key decryption failed` | Missing or incorrect `ZERO_KEY_PASSPHRASE` | Check `/etc/zero_protocol/env` and verify passphrase matches key creation. |
| `WARNING: port not listening!` | Systemd service failed during startup | Inspect `journalctl -u zero-mix -e` for syntax or permission errors. |
| Packets arriving but queue not flushing | System clock skew or corrupted timer loop | Ensure `systemd-timesyncd` or `chrony` is active: `sudo timedatectl status`. |
| Dropped UDP packets under heavy load | Kernel socket buffers too small | Re-apply `sysctl` settings from Section 5.4. |
