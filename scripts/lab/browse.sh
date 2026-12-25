#!/bin/bash
# A person at the client: pages of different sizes with pauses in between. browse.sh SECONDS
end=$((SECONDS + $1)); RANDOM=${SEED:-7}; SITE=93.184.0.1; pages=0
while [ $SECONDS -lt $end ]; do
  u=(); for i in $(seq $((2 + RANDOM % 7))); do u+=(-o /dev/null "https://$SITE/$((3000 + RANDOM * 3))"); done
  curl -sk -m 60 --http1.1 -Z --parallel-max 6 "${u[@]}" && pages=$((pages + 1))
  sleep $((1 + RANDOM % 9)).$((RANDOM % 10))
done
echo "pages: $pages"
