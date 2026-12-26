#!/bin/bash
# Do other programs get out while the tunnel is changed or lost? Runs in the client:
#   SHELL_IN_CLIENT="bash scripts/lab/switch.sh BINARY GUARD_IP" scripts/lab/run.sh BINARY
Z=$1; G=$2; HERE=$(cd "$(dirname "$0")" && pwd)
programs() {
  while :; do curl -s -m 1 -o /dev/null http://93.184.0.1/1000; done &
  python3 -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
while True:
    try: s.sendto(b"x" * 40, ("9.9.9.9", 53))
    except OSError: pass
    time.sleep(0.01)' & wait
}
during() { # WHAT COMMAND...
  python3 "$HERE/leaks.py" "$G" > /tmp/leaks.out & local p=$!; sleep 0.5; local what=$1 t=$SECONDS; shift; "$@" > /tmp/during.out 2>&1
  local took=$((SECONDS - t)); sleep 0.5; kill $p; wait $p; echo "$what ($took s): $(cat /tmp/leaks.out) | $(head -1 /tmp/during.out | cut -c1-90)"
}
site() { curl -s -m 12 -o /dev/null -w '%{http_code}' http://93.184.0.1/1; }
lost() { # the guard answers nobody for a while
  ip netns exec guard nft 'add table ip t; add chain ip t i { type filter hook input priority 0; policy drop; }'
  sleep "$1"; ip netns exec guard nft delete table ip t
  for _ in $(seq 90); do sleep 1; "$Z" daemon --status 2>/dev/null | grep -q CONNECTED && [ "$(site)" = 200 ] && { echo "back by itself"; return; }; done; echo "did not come back"
}
"$Z" daemon --connect 1 > /dev/null 2>&1; sleep 2; echo "connected, the site answers: $(site)"
setsid bash -c "$(declare -f programs); programs" > /dev/null 2>&1 & P=$!
during "level 1 to 3" "$Z" daemon --connect 3; during "connect again at 2" "$Z" daemon --connect 2; echo "the site answers: $(site)"
during "network lost" lost "${LOST:-45}"
"$Z" daemon --disconnect > /dev/null 2>&1; during "disconnected, for comparison" sleep 2; kill -- -$P
