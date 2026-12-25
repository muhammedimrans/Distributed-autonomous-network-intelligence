#!/bin/bash
# Runs in the client's namespace: measure.sh BINARY LEVEL... ; prints one line per figure.
Z=$1; shift; SITE=93.184.0.1; ROUNDS=${ROUNDS:-5}
get() { curl -sk -m 120 -o /dev/null "$@"; }
median() { sort -n | awk '{a[NR]=$1} END{print a[int((NR+1)/2)]}'; }
row() { printf '%-9s %-34s %s\n' "$L" "$1" "$2"; }
several() { for i in $(seq "$ROUNDS"); do get "$@"; done | median; }
head -c 2000000 /dev/urandom > /tmp/lab-up
for L in "$@"; do
  if [ "$L" = direct ]; then :; else
    $Z daemon --disconnect >/dev/null 2>&1
    out=$($Z daemon --connect "$L" 2>&1) || { row FAILED "$(tail -1 <<<"$out")"; continue; }
    sleep 3
  fi
  row "TCP connect (s)"          "$(several -w '%{time_connect}\n' http://$SITE/1)"
  row "HTTPS, first byte (s)"    "$(several -w '%{time_starttransfer}\n' https://$SITE/1000)"
  row "HTTPS, 100 KB page (s)"   "$(several -w '%{time_total}\n' https://$SITE/100000)"
  urls=(); for i in $(seq 24); do urls+=(-o /dev/null "https://$SITE/40000"); done
  row "24 objects of 40 KB, 6 at once (s)" "$(for i in 1 2 3; do s=$(date +%s%N); curl -sk --http1.1 -Z --parallel-max 6 "${urls[@]}"; e=$(date +%s%N); echo $(( (e-s)/1000000 )); done | median | awk '{print $1/1000}')"
  row "5 MB download (KB/s)"     "$(for i in 1 2 3; do get -w '%{speed_download}\n' http://$SITE/5000000; done | median | awk '{printf "%.0f", $1/1000}')"
  row "20 MB download (KB/s)"    "$(get -w '%{speed_download}\n' http://$SITE/20000000 | awk '{printf "%.0f", $1/1000}')"
  row "2 MB upload (KB/s)"       "$(for i in 1 2 3; do get -w '%{speed_upload}\n' --data-binary @/tmp/lab-up http://$SITE/0; done | median | awk '{printf "%.0f", $1/1000}')"
done
[ "$L" = direct ] || $Z daemon --disconnect >/dev/null 2>&1
