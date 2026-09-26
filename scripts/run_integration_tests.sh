#!/usr/bin/env bash
# P1-3: run the integration-test suite (tests/*.rs).
#
#   scripts/run_integration_tests.sh unprivileged   # everything except the
#                                                   # multi-process tests
#   sudo -E scripts/run_integration_tests.sh multiprocess
#                                                   # the 7 tests that spawn
#                                                   # real relay/daemon processes
#
# The multi-process tests start the `zero` daemon, which creates a TUN
# device (root / CAP_NET_ADMIN) and binds relays to the RFC 5737 / RFC 2544
# addresses set up by scripts/setup_test_ip_aliases.sh.
#
# Both modes use --features dev-fixtures,payments_bprime (the multi-process
# tests and several others are gated on dev-fixtures).
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

MODE="${1:-unprivileged}"
FEATURES="dev-fixtures,payments_bprime"

MULTIPROCESS=(
  adr0028_extend_fail_closed_tests
  authority_outage_valid_cache_test
  guard_pinning_v3_capability_test
  l3_nat_punch_real_traffic_test
  pg5_multiprocess_dev_test
  pg5_v3_node_environment_test
  pg5_v3_real_traffic_test
)

is_multiprocess() {
  local t="$1"
  for m in "${MULTIPROCESS[@]}"; do [ "$m" = "$t" ] && return 0; done
  return 1
}

args=()
case "$MODE" in
  unprivileged)
    for f in tests/*.rs; do
      t="$(basename "$f" .rs)"
      is_multiprocess "$t" || args+=(--test "$t")
    done
    ;;
  multiprocess)
    scripts/setup_test_ip_aliases.sh add lo
    for t in "${MULTIPROCESS[@]}"; do args+=(--test "$t"); done
    ;;
  *)
    echo "usage: $0 [unprivileged|multiprocess]" >&2
    exit 2
    ;;
esac

cargo test --no-fail-fast --features "$FEATURES" "${args[@]}"
