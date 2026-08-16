#!/usr/bin/env bash
# Tear down and destroy all ephemeral identities.
#
# Dev identities MUST NEVER be reused on a real network.
set -euo pipefail
cd "$(dirname "$0")"
docker compose down -v --remove-orphans
echo "[testnet] down; volumes and ephemeral identities destroyed."
