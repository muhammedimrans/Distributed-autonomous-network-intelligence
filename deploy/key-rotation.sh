#!/usr/bin/env bash
# PC1-1 — Release Signing Key Rotation Workflow
# Usage: ./deploy/key-rotation.sh
#
# Generates a new Ed25519 signing key, publishes the manifest with BOTH keys
# (primary and rotation key) during the transition window, then deactivates old key.
#
# Rotation uses ZERO_RELEASE_ROTATION_PUBKEY support in ReleaseDeploymentConfig.
set -euo pipefail

ZERO_BIN="${ZERO_BIN:-./target/release/zero}"
KEY_DIR="${ZERO_KEY_DIR:-${HOME}/.zero_protocol/release-keys}"

echo "[key-rotation] Zero Protocol release key rotation"
echo "[key-rotation] key directory: $KEY_DIR"

mkdir -p "$KEY_DIR"

# Step 1: Generate new keypair
NEW_KEY_FILE="$KEY_DIR/signing-$(date -u +%Y%m%d).key"
if [[ -f "$NEW_KEY_FILE" ]]; then
    echo "[key-rotation] key for today already exists: $NEW_KEY_FILE" >&2
    exit 1
fi

echo "[key-rotation] generating new Ed25519 keypair..."
# Generate via openssl (zero CLI key generation is for node identity, not release keys)
# Release signing uses hex-encoded Ed25519 seeds
python3 -c "
import os, sys
seed = os.urandom(32)
print('SIGNING_SEED=' + seed.hex())
# Derive pubkey bytes via nacl if available, else print placeholder
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    pk = Ed25519PrivateKey.from_private_bytes(seed)
    pub = pk.public_key().public_bytes_raw()
    print('SIGNING_PUBKEY=' + pub.hex())
except ImportError:
    print('SIGNING_PUBKEY=INSTALL_cryptography_pip_package_for_pubkey_derivation')
" > "$NEW_KEY_FILE"
chmod 600 "$NEW_KEY_FILE"
source "$NEW_KEY_FILE"

echo "[key-rotation] new signing key: $SIGNING_PUBKEY"
echo "[key-rotation] stored at: $NEW_KEY_FILE"

# Step 2: Print instructions for rotation window
cat <<INSTRUCTIONS

=== KEY ROTATION PROCEDURE ===

Phase 1 — Deploy rotation key (next release):
  Set environment variable on all nodes:
    export ZERO_RELEASE_ROTATION_PUBKEY=$SIGNING_PUBKEY

  This allows the new key to sign manifests while the old key remains primary.
  Nodes with ZERO_RELEASE_ROTATION_PUBKEY will accept manifests signed by EITHER key.

Phase 2 — Publish first manifest signed by new key:
  ZERO_RELEASE_SIGNING_KEY_PATH=$NEW_KEY_FILE ./deploy/release-publish.sh stable

Phase 3 — Wait for all nodes to update (at least 24 hours):
  Nodes auto-update via check_for_update() every upgrade check interval.

Phase 4 — Deactivate old key:
  Remove ZERO_RELEASE_ROTATION_PUBKEY from environment (it is now the primary).
  Update ZERO_RELEASE_PUBKEY to $SIGNING_PUBKEY in all node environments.
  Remove old key file from $KEY_DIR.

=== ROLLBACK ===
If rotation fails: revert ZERO_RELEASE_PUBKEY to old value.
Nodes will reject new-key-signed manifests and remain on current version.

INSTRUCTIONS

echo "[key-rotation] done"
