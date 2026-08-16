#!/usr/bin/env bash
# Bring up the local test network in dependency order.
#
# A node is not usable because it is running. It is usable when attested in
# threshold-signed membership — discovery is not trust (INV-TRUST-03).
set -euo pipefail
cd "$(dirname "$0")"

echo "[testnet] building images"
docker compose build

echo "[testnet] starting authority set (3 required by C19)"
docker compose up -d authority-1 authority-2 authority-3
sleep 3

echo "[testnet] starting relay-role nodes"
docker compose up -d guard relay mix exit sink
sleep 3

echo "[testnet] starting client"
docker compose up -d client

echo "[testnet] up. 'docker compose logs -f' to follow."
echo "[testnet] NOTE: health and metrics endpoints are loopback-only inside each"
echo "[testnet]       container by design (OBS-C3) and are not published to the host."
