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
  hs_v3_live_test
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
      # regression_anchors documents open defects and is expected to fail
      # while they are open; it runs separately below, gated on its register.
      [ "$t" = regression_anchors ] && continue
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

status=0
if [ "$MODE" = multiprocess ]; then
  # These are resource-heavy real-process tests (each spawns authorities +
  # relays + clients and binds many loopback ports). Running the binaries in
  # parallel starves timing-sensitive probes (link padding — progress P1-10),
  # so run each test binary in its own invocation, serially.
  for t in "${MULTIPROCESS[@]}"; do
    echo "── multiprocess: $t ──"
    cargo test --no-fail-fast --features "$FEATURES" --test "$t" -- --test-threads=1 || status=$?
  done
else
  cargo test --no-fail-fast --features "$FEATURES" "${args[@]}" || status=$?
fi

if [ "$MODE" = unprivileged ]; then
  # The open-defect register guard, the log-pairing guard, and every anchor
  # whose defect is closed (these must pass; add an anchor here when its
  # defect comes off OPEN_DEFECTS).
  cargo test --features "$FEATURES" --test regression_anchors -- \
    anchor_open_defects_match_register \
    anchor_obs_t01_no_log_record_pairs_two_peers \
    anchor_eds_006_t01_emission_rate_independent_of_traffic \
    anchor_eds_008_t01_relay_retains_no_linkage_state \
    anchor_eds_007_t01_containment_survives_abnormal_termination \
    anchor_eds_009_t01_single_egress_enforcement_point \
    anchor_eds_009_t06_flow_attributes_randomly_allocated || status=$?
fi
exit "$status"
