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
# Both modes use --features dev-fixtures (the multi-process
# tests and several others are gated on dev-fixtures).
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

MODE="${1:-unprivileged}"
FEATURES="dev-fixtures"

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
    [ "$#" -gt 1 ] && MULTIPROCESS=("${@:2}")
    # These tests run the real client, whose containment firewall blocks this
    # machine's outgoing traffic and outlives the client on purpose. In the
    # host's own network that cuts off the CI runner (or your SSH session), so
    # they get a private network namespace with an uplink that leads nowhere.
    if [ -z "${ZP_TEST_NETNS:-}" ]; then
      exec unshare --net env ZP_TEST_NETNS=1 "$0" "$@"
    fi
    export CARGO_NET_OFFLINE=true
    ip link set lo up
    ip link add zpup0 type veth peer name zpup1
    ip link set zpup1 up
    ip addr add 10.99.0.2/24 dev zpup0
    ip link set zpup0 up
    ip route add default via 10.99.0.1
    scripts/setup_test_ip_aliases.sh add lo
    # The client's tunnelled connections go to addresses of this same machine.
    # Look those up as routes, not as local addresses, or they never enter the
    # tunnel; and let answers from them come back in through it.
    sysctl -qw net.ipv4.conf.all.accept_local=1 net.ipv4.conf.default.accept_local=1
    ip rule add pref 1 oif zp0 lookup main
    ip rule add pref 2 lookup local
    ip rule del pref 0
    # Nobody answers there. Without this the exit, which is on the same machine
    # as the client, would look for the resolvers through the client's tunnel,
    # and every question would go round until all connections are used up.
    for a in 1.1.1.1 8.8.8.8 9.9.9.9; do ip route add unreachable "$a"; done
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
    # A hung network test must name itself, not stall the whole run.
    timeout --kill-after=10 600 cargo test --no-fail-fast --features "$FEATURES" --test "$t" -- --test-threads=1 \
      || { code=$?; echo "── $t: exit $code (124 = timed out)"; status=$code; }
  done
else
  cargo test --no-fail-fast --features "$FEATURES" "${args[@]}" || status=$?
fi

if [ "$MODE" = unprivileged ]; then
  # Every anchor, plus the open-defect register guard: OPEN_DEFECTS is
  # empty, so there is no anchor left whose defect is still open and which
  # would therefore be expected to fail.
  cargo test --features "$FEATURES" --test regression_anchors -- \
    anchor_open_defects_match_register \
    anchor_obs_t01_no_log_record_pairs_two_peers \
    anchor_eds_001_t01_packet_size_invariant_across_hops \
    anchor_eds_002_t03_no_unauthenticated_handshake_fallback \
    anchor_eds_003_t01_return_traffic_differs_per_link \
    anchor_eds_006_t01_emission_rate_independent_of_traffic \
    anchor_eds_006_t02_no_arrival_to_emission_path \
    anchor_eds_008_t03_replay_memory_independent_of_sessions \
    anchor_eds_008_t01_relay_retains_no_linkage_state \
    anchor_eds_007_t01_containment_survives_abnormal_termination \
    anchor_eds_009_t01_single_egress_enforcement_point \
    anchor_eds_009_t06_flow_attributes_randomly_allocated || status=$?
fi
exit "$status"
