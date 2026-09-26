#!/usr/bin/env bash
# P1-4: add the host-local IP aliases the multi-process integration tests
# bind their relay processes to (RFC 5737 TEST-NET-1/2/3 and RFC 2544
# benchmarking addresses). These ranges are used because the relay
# announce-address validator rejects loopback/private addresses, and the
# V3 path-diversity rules require each hop in a different IPv4 /16.
#
# Usage:   sudo scripts/setup_test_ip_aliases.sh [add|del] [interface]
# Default: add on `lo`. Idempotent: existing addresses are skipped.
#
# Tests that need this: adr0028_extend_fail_closed_tests,
# authority_outage_valid_cache_test, guard_pinning_v3_capability_test,
# l3_nat_punch_real_traffic_test, pg5_v3_node_environment_test,
# pg5_v3_real_traffic_test (all `--features dev-fixtures`).
set -euo pipefail

ACTION="${1:-add}"
IFACE="${2:-lo}"

ADDRS=(
  192.0.2.2 192.0.2.6 192.0.2.20 192.0.2.21
  198.51.100.2 198.51.100.6
  203.0.113.2 203.0.113.6 203.0.113.99
  198.18.0.2 198.18.0.3 198.18.0.6 198.18.0.7
)

if ! command -v ip >/dev/null 2>&1; then
  echo "error: 'ip' (iproute2) is required" >&2
  exit 1
fi

for a in "${ADDRS[@]}"; do
  case "$ACTION" in
    add)
      if ip -4 addr show dev "$IFACE" | grep -qw "$a"; then
        continue
      fi
      ip addr add "$a/32" dev "$IFACE"
      ;;
    del)
      ip addr del "$a/32" dev "$IFACE" 2>/dev/null || true
      ;;
    *)
      echo "usage: $0 [add|del] [interface]" >&2
      exit 2
      ;;
  esac
done

echo "OK: ${ACTION} ${#ADDRS[@]} test addresses on ${IFACE}"
