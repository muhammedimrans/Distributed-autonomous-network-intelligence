#!/usr/bin/env bash
# PC1-1 — Release Server Publication Workflow
# Usage: ./deploy/release-publish.sh <channel> <binary_path> <signing_key_path>
#
# Publishes a signed release manifest + binary to the release server.
# Requires: ZERO_RELEASE_SERVER (rsync destination or HTTP upload URL)
#           ZERO_RELEASE_PUBKEY (hex Ed25519 public key, stored server-side)
set -euo pipefail

CHANNEL="${1:-stable}"
BINARY="${2:-./target/release/zero}"
SIGNING_KEY="${3:-${ZERO_RELEASE_SIGNING_KEY_PATH:-}}"

if [[ -z "$SIGNING_KEY" ]]; then
    echo "ERROR: signing key not specified. Pass as \$3 or set ZERO_RELEASE_SIGNING_KEY_PATH" >&2
    exit 1
fi

if [[ ! -f "$BINARY" ]]; then
    echo "ERROR: binary not found at $BINARY" >&2
    exit 1
fi

VERSION=$(./target/release/zero --version 2>/dev/null | awk '{print $2}' || echo "unknown")
SHA256=$(sha256sum "$BINARY" | awk '{print $1}')
TIMESTAMP=$(date -u +%s)

echo "[release-publish] channel=$CHANNEL version=$VERSION sha256=$SHA256"

# Sign the release using the zero CLI
MANIFEST_JSON=$(cat <<EOF
{
  "channel": "$CHANNEL",
  "version": "$VERSION",
  "url": "${ZERO_RELEASE_BASE_URL:-https://releases.zero.network}/$CHANNEL/zero",
  "sha256": "$SHA256",
  "published_at": $TIMESTAMP
}
EOF
)

MANIFEST_FILE=$(mktemp /tmp/zero-manifest-XXXXXX.json)
echo "$MANIFEST_JSON" > "$MANIFEST_FILE"

echo "[release-publish] signing manifest..."
SIG=$(./target/release/zero release sign "$MANIFEST_FILE" --key "$SIGNING_KEY" 2>/dev/null || {
    echo "ERROR: failed to sign manifest. Ensure binary is built and signing key is valid." >&2
    rm -f "$MANIFEST_FILE"
    exit 1
})

echo "[release-publish] signature: ${SIG:0:32}..."

# Write signed manifest
SIGNED_MANIFEST=$(cat <<EOF
{
  "channel": "$CHANNEL",
  "version": "$VERSION",
  "url": "${ZERO_RELEASE_BASE_URL:-https://releases.zero.network}/$CHANNEL/zero",
  "sha256": "$SHA256",
  "published_at": $TIMESTAMP,
  "signature": "$SIG"
}
EOF
)

SIGNED_FILE="release-$CHANNEL.json"
echo "$SIGNED_MANIFEST" > "$SIGNED_FILE"
echo "[release-publish] manifest written to $SIGNED_FILE"

# Upload (rsync to release server)
if [[ -n "${ZERO_RELEASE_SERVER:-}" ]]; then
    echo "[release-publish] uploading binary to $ZERO_RELEASE_SERVER/$CHANNEL/"
    rsync -avz --progress "$BINARY" "$ZERO_RELEASE_SERVER/$CHANNEL/zero"
    rsync -avz "$SIGNED_FILE" "$ZERO_RELEASE_SERVER/$CHANNEL/manifest.json"
    echo "[release-publish] upload complete"
else
    echo "[release-publish] ZERO_RELEASE_SERVER not set — skipping upload"
    echo "[release-publish] artifacts ready for manual upload:"
    echo "  binary:   $BINARY"
    echo "  manifest: $SIGNED_FILE"
fi

rm -f "$MANIFEST_FILE"
echo "[release-publish] done — $CHANNEL channel updated to $VERSION"
