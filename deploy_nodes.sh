#!/usr/bin/env bash
# Deploy zero binary to all 4 Hetzner nodes: exit → mix2 → mix1 → guard
set -euo pipefail

BINARY="target/release/zero"
SSH_KEY="$HOME/.ssh/zero_nodes"
REMOTE_PATH="/root/zero_protocol/zero_protocol/target/release/zero"

NODES=(
  "204.168.195.49:zero-exit:9004"
  "204.168.174.147:zero-mix2:9003"
  "204.168.177.167:zero-mix1:9002"
  "89.167.84.13:zero-guard:9001"
)

if [[ ! -f "$BINARY" ]]; then
  echo "ERROR: $BINARY not found. Run 'cargo build --release' first."
  exit 1
fi

echo "=== Binary info ==="
ls -lh "$BINARY"
sha256sum "$BINARY"
echo

echo "=== Staging /tmp/zero_new on all nodes ==="
for entry in "${NODES[@]}"; do
  IP="${entry%%:*}"
  echo "  -> $IP"
  scp -i "$SSH_KEY" -o StrictHostKeyChecking=accept-new \
    "$BINARY" "root@${IP}:/tmp/zero_new"
done
echo

for entry in "${NODES[@]}"; do
  IP="${entry%%:*}"
  REST="${entry#*:}"
  SERVICE="${REST%%:*}"
  PORT="${REST##*:}"

  echo "=== Upgrading $SERVICE on $IP (port $PORT) ==="

  ssh -i "$SSH_KEY" "root@${IP}" bash -s << EOF
set -e
echo "[\$(hostname)] stopping $SERVICE..."
systemctl stop $SERVICE

if [[ -f "$REMOTE_PATH" ]]; then
  cp "$REMOTE_PATH" "${REMOTE_PATH}.bak"
fi

cp /tmp/zero_new "$REMOTE_PATH"
chmod +x "$REMOTE_PATH"

# systemd's ExecStart runs /usr/local/bin/zero, not REMOTE_PATH (the
# build-tree output path) -- copy the staged binary there too, or the
# service keeps running the old binary with no error. Service is already
# stopped above, so this is stop-then-copy-then-start: overwriting a
# running binary fails with "Text file busy" on Linux.
if [[ -f /usr/local/bin/zero ]]; then
  cp /usr/local/bin/zero /usr/local/bin/zero.bak
fi
cp /tmp/zero_new /usr/local/bin/zero
chmod +x /usr/local/bin/zero
rm -f /tmp/zero_new

systemctl start $SERVICE
sleep 3

echo "[\$(hostname)] active: \$(systemctl is-active $SERVICE)"
echo "[\$(hostname)] port $PORT:"
ss -ulnp | grep ":$PORT " || echo "WARNING: port $PORT not listening!"
echo "[\$(hostname)] last 15 log lines:"
journalctl -u $SERVICE -n 15 --no-pager
EOF

  echo
  read -p "    $SERVICE looks healthy? Continue to next node? [y/N] " ok
  if [[ "$ok" != "y" && "$ok" != "Y" ]]; then
    echo "Aborted. Rollback this node:"
    echo "  ssh -i $SSH_KEY root@$IP"
    echo "  systemctl stop $SERVICE && cp /usr/local/bin/zero.bak /usr/local/bin/zero && mv ${REMOTE_PATH}.bak $REMOTE_PATH && systemctl start $SERVICE"
    exit 1
  fi
  echo
done

echo "=== All 4 nodes upgraded ==="
