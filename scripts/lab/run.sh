#!/bin/bash
# A whole network on one Linux machine, with the distances of a real one:
#
#   sudo scripts/lab/run.sh BINARY [direct] 1 2 3
#
# BINARY is a `zero` built with --features authority-live. Every server has a network
# namespace of its own; wire.c carries the packets between them. TOPOLOGY=file uses
# other distances. Needs iproute2, gcc, python3, curl and openssl.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); Z=$(readlink -f "$1"); shift
TOPOLOGY=${TOPOLOGY:-$HERE/topology}; W=$(mktemp -d /tmp/zero-lab.XXXX); PIDS=()
NODES=($(awk '$1=="node"{print $2}' "$TOPOLOGY")); ip_of() { awk -v n="$1" '$1=="node"&&$2==n{print $3}' "$TOPOLOGY"; }
stop() { kill "${PIDS[@]}" 2>/dev/null; wait 2>/dev/null; for n in "${NODES[@]}"; do ip netns del "$n" 2>/dev/null; done; [ -n "${KEEP:-}" ] && echo "logs: $W" || rm -rf "$W"; }
trap stop EXIT
export ZERO_KEY_PASSPHRASE=lab
unset https_proxy http_proxy HTTPS_PROXY HTTP_PROXY ALL_PROXY all_proxy
bg() { local log=$1; shift; "$@" >"$W/$log.log" 2>&1 & PIDS+=($!); }
gcc -O2 -o "$W/wire" "$HERE/wire.c" || exit 1
for n in "${NODES[@]}"; do ip netns del "$n" 2>/dev/null; ip netns add "$n"; done
bg wire "$W/wire" "$TOPOLOGY"; sleep 1
for n in "${NODES[@]}"; do
  ip -n "$n" link set lo up; ip -n "$n" addr add "$(ip_of "$n")/32" dev eth0; ip -n "$n" link set eth0 mtu 1500 up
  ip -n "$n" route add default via 10.99.0.1 dev eth0 onlink
  ip netns exec "$n" sysctl -qw net.ipv4.tcp_no_metrics_save=1 2>/dev/null
done

cd "$W"; mkdir keys state home; export HOME=$W/home
"$Z" admin-da keygen --out keys/admin.toml --key-id admin-da-01 >/dev/null 2>&1
for i in 1 2; do "$Z" trust-anchor keygen --out keys/ta$i.toml --key-id trust-anchor-0$i >/dev/null 2>&1; done
{ echo 'k = 2'; "$Z" roster authorities keys/ta1.toml keys/ta2.toml; } >roots.toml
A=$("$Z" roster admin_roster keys/admin.toml); T=$("$Z" roster trust_roster keys/ta1.toml keys/ta2.toml)
cat >admin.toml <<X
authority_id = "admin-da-01"
key_path = "keys/admin.toml"
admin_k = 1
submission_bind = "127.0.0.1:8091"
vote_export_bind = "127.0.0.1:8092"
measurement_export_bind = "127.0.0.1:8093"
probe_fingerprints = []
probe_interval_secs = 60
state_dir = "state/admin"
$A
X
anchor() { cat >"$1.toml" <<X
authority_id = "trust-anchor-0$2"
signer_key_paths = ["keys/ta$2.toml"]
admin_k = 1
trust_k = 2
admin_vote_endpoints = [$3]
admin_measurement_endpoints = []
publication_bind = "$4"
partial_signing = true
partial_signing_bind = "127.0.0.1:$5"
partial_endpoints = [$6]
state_dir = "state/$1"
$7
$A
$T
X
}
VOTE='"http://127.0.0.1:8092/vote"'; FROM='reconstruct_from_url = "http://127.0.0.1:8096/api/v1/consensus"'
anchor ta1 1 "$VOTE" 127.0.0.1:0 8094 "" "$FROM"; anchor ta2 2 "$VOTE" 127.0.0.1:0 8095 "" "$FROM"
anchor merge 1 "" 0.0.0.0:8096 0 '"http://127.0.0.1:8094/partial", "http://127.0.0.1:8095/partial"' 'min_relays = 4'
auth="ip netns exec authority"
bg admin $auth "$Z" admin-da start --config admin.toml; sleep 2
for n in guard mix1 mix2 exit client; do bg "forward-$n" ip netns exec "$n" python3 "$HERE/forward.py" "$(ip_of authority)" $([ "$n" = client ] && echo authority); mkdir -p "$W/$n/.zero_protocol"; cp roots.toml "$W/$n/.zero_protocol/dirauth_roots.toml"; done
for n in guard mix1 mix2 exit; do
  a=$(ip_of "$n"):9001
  HOME=$W/$n ip netns exec "$n" "$Z" node install --type "${n%[0-9]}" --bind "$a" --announce "$a" --dir http://127.0.0.1:8096 --no-service >"$n.install.log" 2>&1
  HOME=$W/$n $auth "$Z" node submit-descriptor --admin-da http://127.0.0.1:8091/submit >>"$n.install.log" 2>&1 || cat "$n.install.log"
done
bg ta1 $auth "$Z" trust-anchor partial-sign --config ta1.toml; bg ta2 $auth "$Z" trust-anchor partial-sign --config ta2.toml; sleep 1
bg merge $auth "$Z" trust-anchor merge-start --config merge.toml --interval-secs 2
for i in $(seq 30); do sleep 1; $auth curl -sf http://127.0.0.1:8096/api/v1/consensus >consensus.json && break; done
[ -s consensus.json ] || { echo "no consensus"; tail -3 merge.log; exit 1; }
for n in guard mix1 mix2 exit; do a=$(ip_of "$n"):9001; HOME=$W/$n B=$Z; [ "$n" = exit ] && B=${EXIT:-$Z}; bg "$n" ip netns exec "$n" "$B" node "$a" --type "${n%[0-9]}" --dir http://127.0.0.1:8096; done
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=site -keyout site.key -out site.crt 2>/dev/null; cat site.key site.crt >site.pem
bg site ip netns exec site python3 "$HERE/site.py" "$W/site.pem"; sleep 4
export HOME=$W/client; client="ip netns exec client"
[ "${1:-}" = direct ] && { $client bash "$HERE/measure.sh" "$Z" direct; shift; }
bg daemon $client "$Z" daemon --dir http://127.0.0.1:8096; sleep 3
if [ -n "${SHELL_IN_CLIENT:-}" ]; then $client bash -c "$SHELL_IN_CLIENT"; else $client bash "$HERE/measure.sh" "$Z" "$@"; fi
