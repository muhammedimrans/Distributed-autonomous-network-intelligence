#!/bin/bash
# Zero Protocol testnet client (v6): waits for 4 relays in the signed consensus, connects at L3, runs the test matrix.
# Output -> serial console. All apt installs happen BEFORE the daemon starts (containment blocks the network afterwards).
exec > >(tee -a /var/log/zp-client.log) 2>&1
export DEBIAN_FRONTEND=noninteractive HOME=/root
MD=http://metadata.google.internal/computeMetadata/v1/instance
AUTH=$(curl -sf -H 'Metadata-Flavor: Google' $MD/attributes/zp-authority-ip)
S() { echo "ZPSTATUS[client] $*"; }
LOCALIP=$(curl -sf -H 'Metadata-Flavor: Google' $MD/network-interfaces/0/ip)
ZPN=$(curl -sf -m 5 -H 'Metadata-Flavor: Google' $MD/attributes/zp-stress-n || echo 60)   # read BEFORE the daemon starts: under containment the metadata server is routed into the tunnel and this call would hang ~2 min
ZPR=$(curl -sf -m 5 -H 'Metadata-Flavor: Google' $MD/attributes/zp-stress-oldrange || echo 20)   # forced-source-port phase (ADR 0048); also read before the daemon starts
ZPC=$(curl -sf -m 5 -H 'Metadata-Flavor: Google' $MD/attributes/zp-cycles || echo 0)       # N x (disconnect, connect) cycles counting hop-1 handshake failures
ZRO=$(curl -sf -m 5 -H 'Metadata-Flavor: Google' $MD/attributes/zp-rollover || echo 0)     # 1 = fresh-client test right after an hourly consensus boundary
ZPL=$(curl -sf -m 5 -H 'Metadata-Flavor: Google' $MD/attributes/zp-levels || echo "3 2 1 3")   # levels to measure, in this order
ZPB=$(curl -sf -m 5 -H 'Metadata-Flavor: Google' $MD/attributes/zp-browse || echo "")   # LEVEL[:RATE] to browse at while the lines are recorded
ZPQ=$(curl -sf -m 5 -H 'Metadata-Flavor: Google' $MD/attributes/zp-rounds || echo 3)   # downloads and uploads per level and size
ZPBS=$(curl -sf -m 5 -H 'Metadata-Flavor: Google' $MD/attributes/zp-browse-seconds || echo 420)
curl -sf -m 5 -H 'Metadata-Flavor: Google' $MD/attributes/zp-record > /tmp/record.py || rm -f /tmp/record.py
ZSA=$(curl -sf -m 5 -H 'Metadata-Flavor: Google' $MD/attributes/zp-start-at || echo 0)     # epoch: hold the first connect until then
S "start (v6) authority=$AUTH local=$LOCALIP cycles=$ZPC rollover=$ZRO start-at=$ZSA"

# ---- consensus rollover test: a FRESH client right after an hourly boundary (consensus periods are unix_seconds/3600) ----
rollover_test() {
  local NOW NB k T0 OUT
  NOW=$(date +%s); NB=$(( (NOW/3600+1)*3600 ))
  S "rollover: next boundary $NB ($(date -u -d @$NB +%H:%M:%S) UTC), now $(date -u +%H:%M:%S)"
  HOME=/root timeout 60 /usr/local/bin/zero daemon --disconnect >/dev/null 2>&1
  for O in 7 20 35 50 70 95; do
    while [ "$(date +%s)" -lt $((NB+O)) ]; do sleep 0.5; done
    T0=$(date +%s)
    OUT=$(HOME=/root timeout 120 /usr/local/bin/zero daemon --connect 3 2>&1 | tr '\n' ' ' | cut -c1-200)
    S "rollover connect at boundary+$((T0-NB)) s took $(( $(date +%s)-T0 )) s: $OUT"
    S "rollover TUN check: $(curl -sS -m 12 -o /dev/null -w 'http=%{http_code} t=%{time_total}s' http://1.1.1.1/ 2>&1 | head -c 100)"
    HOME=/root timeout 60 /usr/local/bin/zero daemon --disconnect >/dev/null 2>&1
  done
  S "rollover previous-period retries (ADR 0050): $(journalctl -b -u zp-client --since @$NB --no-pager 2>/dev/null | grep -ac 'rebuilding once against the previous period') ; auth_tag failures left: $(journalctl -b -u zp-client --since @$NB --no-pager 2>/dev/null | grep -ac 'AuthTagMismatch')"
  journalctl -b -u zp-client --since @$NB --no-pager 2>/dev/null | grep -aE 'previous period|AuthTag|\[reputation\]|accepted: period' | head -24 | cut -c1-210 | sed 's/^/ZPSTATUS[client] ro: /'
  HOME=/root timeout 120 /usr/local/bin/zero daemon --connect 3 >/dev/null 2>&1; sleep 10   # leave the client connected for the phases that follow
  S "rollover journal since the boundary (consensus/auth lines): $(journalctl -b -u zp-client --since @$NB --no-pager 2>/dev/null | grep -ai 'consensus\|AuthTag\|period\|client_complete' | head -8 | cut -c40-200 | tr '\n' '|')"
  S "rollover client_complete failures since the boundary: $(journalctl -b -u zp-client --since @$NB --no-pager 2>/dev/null | grep -ac 'client_complete failed')"
}
# ---- consensus probe (2026-12-14 run 4): what the authority serves, as a plain HTTP client sees it. Runs only while the client is NOT contained
#      (before the first connect and in the --disconnect windows); a failed fetch is logged once per streak. 3 s cadence within 30 s before to 90 s after
#      each hourly boundary, 20 s otherwise. chain_ok compares a new period's prev_hash with the BLAKE2b-256 of the previous period's last body seen
#      (JCS approximated by sorted compact JSON; ASCII and integers only, so it is exact for these documents). ----
cat > /usr/local/bin/zp-probe.py <<'ZP_PROBE_EOF'
import sys, json, hashlib, time, os
ST = "/tmp/zp-probe.state"
try:
    st = json.load(open(ST))
except Exception:
    st = {"last_period": None, "hash": {}}
raw = sys.stdin.read()
now = time.strftime("%H:%M:%S", time.gmtime())
try:
    d = json.loads(raw)
except Exception:
    if st.get("failing") != 1:
        print("ZPSTATUS[client] probe %s fetch/parse failed (len=%d)" % (now, len(raw)), flush=True)
    st["failing"] = 1
    json.dump(st, open(ST, "w")); sys.exit(0)
st["failing"] = 0
KEYS = ["doc_type","schema","protocol_versions","min_client_version","period","valid_from","valid_until","prev_hash","params","relays","families","bandwidth_weights","shared_random","revocations","network_attribution","merkle_knowledge_root"]
body = {k: d[k] for k in KEYS if k in d}
if body.get("merkle_knowledge_root") is None:
    body.pop("merkle_knowledge_root", None)
h = "b2:" + hashlib.blake2b(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(), digest_size=32).hexdigest()
per = str(d.get("period"))
prev = d.get("prev_hash", "")
hs = st["hash"]
note = []
if per in hs and hs[per] != h:
    note.append("BODY_CHANGED_WITHIN_PERIOD(was %s)" % hs[per][3:15])
new_period = st.get("last_period") != per
if new_period:
    lp = st.get("last_period")
    if lp is not None and lp in hs:
        note.append("chain_ok=%s (prev_hash %s vs held-hash-of-%s %s)" % (prev == hs[lp], prev[3:15] or "EMPTY", lp, hs[lp][3:15]))
    else:
        note.append("first_seen prev_hash=%s" % (prev[3:15] or "EMPTY"))
    st["last_period"] = per
hs[per] = h
for k in list(hs):
    if int(k) < int(per) - 3:
        del hs[k]
if new_period or note or int(time.time()) % 60 < 20:
    print("ZPSTATUS[client] probe %s period=%s relays=%d sigs=%d hash=%s prev=%s %s" % (now, per, len(d.get("relays", [])), len(d.get("signatures", [])), h[3:15], prev[3:15] or "EMPTY", " ".join(note)), flush=True)
json.dump(st, open(ST, "w"))
ZP_PROBE_EOF
probe_loop() {
  local R
  while true; do
    curl -s -m 4 http://127.0.0.1:8096/api/v1/consensus 2>/dev/null | python3 /usr/local/bin/zp-probe.py
    R=$(( $(date +%s) % 3600 ))
    if [ "$R" -ge 3570 ] || [ "$R" -le 90 ]; then sleep 3; else sleep 20; fi
  done
}
apt-get update -y; apt-get install -y curl socat jq python3 iproute2 tcpdump iputils-ping ca-certificates dnsutils
command -v dig >/dev/null && S "dig present" || S "WARNING dig missing"
for i in $(seq 1 90); do
  curl -sf -m 5 "http://$AUTH:8000/SHA256SUMS" -o /tmp/SHA256SUMS && curl -sf -m 5 "http://$AUTH:8000/dirauth_roots.toml" -o /tmp/dirauth_roots.toml && break
  S "waiting for authority artifacts ($i)"; sleep 10
done
[ -s /tmp/dirauth_roots.toml ] || { S "ERROR no authority artifacts"; exit 1; }
curl -sf -m 120 "http://$AUTH:8000/zero" -o /tmp/zero && (cd /tmp && sha256sum -c SHA256SUMS) || { S "ERROR binary download/verify"; exit 1; }
install -m 755 /tmp/zero /usr/local/bin/zero
if [ "$(curl -sf -H 'Metadata-Flavor: Google' $MD/attributes/zp-use-patched || true)" = "1" ]; then
  for i in $(seq 1 90); do curl -sf -m 5 "http://$AUTH:8000/SHA256SUMS-patched" -o /tmp/SHA256SUMS-patched && break; S "waiting for patched binary ($i)"; sleep 10; done
  curl -sf -m 120 "http://$AUTH:8000/zero-patched" -o /tmp/zero-patched && (cd /tmp && sha256sum -c SHA256SUMS-patched) && install -m 755 /tmp/zero-patched /usr/local/bin/zero \
    && S "PATCHED client binary installed ($(sha256sum /usr/local/bin/zero | cut -c1-16))" || { S "ERROR patched binary"; exit 1; }
fi
mkdir -p /root/.zero_protocol && cp /tmp/dirauth_roots.toml /root/.zero_protocol/dirauth_roots.toml
cat > /etc/systemd/system/zp-dirfwd.service <<ZP_UNIT_EOF
[Unit]
Description=zp directory forwarder
After=network-online.target
[Service]
ExecStart=/usr/bin/socat TCP-LISTEN:8096,bind=127.0.0.1,fork,reuseaddr TCP:$AUTH:8096
Restart=always
[Install]
WantedBy=multi-user.target
ZP_UNIT_EOF
systemctl daemon-reload; systemctl enable --now zp-dirfwd; sleep 2
probe_loop & PROBE_PID=$!
S "consensus probe started (pid $PROBE_PID)"

N=0
for i in $(seq 1 80); do
  N=$(curl -s -m 5 http://127.0.0.1:8096/api/v1/consensus | python3 -c 'import sys,json
try: print(len(json.load(sys.stdin).get("relays",[])))
except Exception: print(0)')
  S "consensus relays=$N (try $i)"; [ "$N" -ge 4 ] && break; sleep 10
done
[ "$N" -ge 4 ] || { S "ERROR consensus never reached 4 relays (N=$N)"; exit 1; }
sleep 45   # relays reload the settled consensus once it lists 4 relays; give them time before the first handshake
if [ "${ZSA:-0}" -gt 0 ]; then W=$((ZSA-$(date +%s))); [ "$W" -gt 0 ] && { S "holding the first connect for $W s (start-at $ZSA)"; sleep "$W"; }; fi

cat > /etc/systemd/system/zp-client.service <<ZP_UNIT2_EOF
[Unit]
Description=zero daemon (testnet client)
After=network-online.target zp-dirfwd.service
[Service]
Environment=HOME=/root
Environment=ZERO_REQUIRE_V3=1
ExecStart=/usr/local/bin/zero daemon --no-local-nodes --dir http://127.0.0.1:8096
StandardOutput=journal+console
StandardError=journal+console
Restart=on-failure
[Install]
WantedBy=multi-user.target
ZP_UNIT2_EOF
rm -f /root/.zero_protocol/reputation.db   # a previous failed run may have blacklisted relays
systemctl daemon-reload; systemctl restart zp-client; sleep 8
S "daemon active: $(systemctl is-active zp-client)"
IF=$(ip -o -4 route show to default | awk '{print $5}' | head -1)
rm -f /tmp/wire.pcap
tcpdump -nn -i "$IF" -w /tmp/wire.pcap 'udp and portrange 9001-9010' >/dev/null 2>&1 & TD=$!
RO_DONE=0
if [ "$ZRO" = 1 ]; then
  GAP=$(( ( ($(date +%s)/3600+1)*3600 ) - $(date +%s) ))
  if [ "$GAP" -ge 5 ] && [ "$GAP" -le 720 ]; then rollover_test; HOME=/root timeout 60 /usr/local/bin/zero daemon --disconnect >/dev/null 2>&1; sleep 3; RO_DONE=1; fi
fi
S "connect L3: $(HOME=/root timeout 120 /usr/local/bin/zero daemon --connect 3 2>&1 | tr '\n' ' ')"
sleep 10
S "status: $(HOME=/root timeout 20 /usr/local/bin/zero daemon --status 2>&1 | tr '\n' ' ' | cut -c1-600)"
S "tun: $(ip -o addr show zp0 2>&1 | tr '\n' ' ' | cut -c1-200)"
S "traffic window start $(date -u +%H:%M:%S) UTC (guard capture should overlap this)"

# --- TUN path (kernel routes through zp0) ---
S "ping 1.1.1.1: $(ping -c 3 -W 5 1.1.1.1 2>&1 | tail -2 | tr '\n' ' ')"
S "TUN https IP-literal (egress): $(curl -sS -m 30 https://1.1.1.1/cdn-cgi/trace 2>&1 | grep -E '^(ip|colo|loc)=|curl:' | tr '\n' ' ' | head -c 200)"
S "TUN http  IP-literal: $(curl -sS -m 30 -o /dev/null -w 'http=%{http_code} t=%{time_total}s' http://1.1.1.1/ 2>&1 | head -c 200)"

# --- DNS: the daemon's DoH proxy listens on 127.0.0.1:5354 ---
DIGOUT=$(dig +short +time=8 +tries=1 @127.0.0.1 -p 5354 example.com 2>&1 | head -3 | tr '\n' ' ')
S "dig @127.0.0.1 -p 5354 example.com: '${DIGOUT:-EMPTY}'"
S "dig @127.0.0.1 (port 53) example.com: '$(dig +short +time=5 +tries=1 @127.0.0.1 example.com 2>&1 | head -3 | tr '\n' ' ')'"
RIP=$(printf '%s' "$DIGOUT" | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -1)
if [ -n "$RIP" ]; then
  S "TUN https hostname (resolved via proxy -> $RIP): $(curl -sS -m 30 --resolve example.com:443:$RIP -o /dev/null -w 'http=%{http_code} t=%{time_total}s' https://example.com/ 2>&1 | head -c 200)"
else
  S "TUN https hostname: SKIPPED (proxy returned no IPv4)"
fi
S "system resolver path (blocked by containment, expected): $(curl -sS -m 10 -o /dev/null -w 'http=%{http_code}' https://example.com/ 2>&1 | head -c 120)"

# --- SOCKS5 on 127.0.0.1:1080 ---
S "SOCKS5 listener: $(ss -ltn 'sport = :1080' 2>&1 | tail -n +2 | tr '\n' ' ' | head -c 160)"
S "SOCKS http  IP-literal:  $(curl -sS -m 40 --socks5 127.0.0.1:1080 -o /dev/null -w 'http=%{http_code} t=%{time_total}s' http://1.1.1.1/ 2>&1 | head -c 200)"
S "SOCKS https IP-literal (egress): $(curl -sS -m 40 --socks5 127.0.0.1:1080 https://1.1.1.1/cdn-cgi/trace 2>&1 | grep -E '^(ip|colo|loc)=|curl:' | tr '\n' ' ' | head -c 200)"
S "SOCKS http  hostname (remote DNS): $(curl -sS -m 40 --socks5-hostname 127.0.0.1:1080 -o /dev/null -w 'http=%{http_code} t=%{time_total}s' http://example.com/ 2>&1 | head -c 200)"
S "SOCKS https hostname (remote DNS): $(curl -sS -m 40 --socks5-hostname 127.0.0.1:1080 -o /dev/null -w 'http=%{http_code} t=%{time_total}s' https://example.com/ 2>&1 | head -c 200)"

# --- uploads: the time must grow evenly with the size, and the last one must finish ---
SPIP=$(dig +short +time=8 +tries=2 @127.0.0.1 -p 5354 speed.cloudflare.com 2>/dev/null | grep -E '^[0-9.]+$' | head -1)
for B in 100000 300000 900000; do
  head -c $B /dev/urandom > /tmp/up.part
  S "upload of $((B/1000)) KB: $(curl -sS -m 150 --resolve speed.cloudflare.com:443:$SPIP -o /dev/null -w 'http=%{http_code} t=%{time_total}s' --data-binary @/tmp/up.part https://speed.cloudflare.com/__up 2>&1 | head -c 200)"
done

# --- sustained real traffic so the guard-side capture sees data cells on both links ---
S "sustained traffic: 30s of ping + SOCKS fetches"
ping -q -c 150 -i 0.2 1.1.1.1 >/tmp/ping-sustained.txt 2>&1 & PP=$!
for i in 1 2 3 4 5 6; do curl -sS -m 10 --socks5 127.0.0.1:1080 -o /dev/null https://1.1.1.1/ 2>/dev/null; sleep 3; done
wait $PP   # wait for the ping only: a bare 'wait' would also wait for the background tcpdump forever
S "sustained ping: $(tail -2 /tmp/ping-sustained.txt | tr '\n' ' ')"
S "traffic window end $(date -u +%H:%M:%S) UTC"

sleep 3; kill $TD 2>/dev/null; sleep 1
S "wire: $(tcpdump -nn -r /tmp/wire.pcap 2>/dev/null | wc -l) pkts on udp 9001-9010"
S "wire len histogram: $(tcpdump -nn -r /tmp/wire.pcap udp 2>/dev/null | grep -o 'length [0-9]*' | sort | uniq -c | sort -rn | head -5 | tr '\n' ';')"
S "non-cell datagrams len4  flows: $(tcpdump -nn -r /tmp/wire.pcap 'udp and ip[2:2]=32' 2>/dev/null | awk '{d=$5; sub(/:$/,"",d); print $3" > "d}' | sort | uniq -c | sort -rn | head -5 | tr '\n' ';')"
S "non-cell datagrams len38 flows: $(tcpdump -nn -r /tmp/wire.pcap 'udp and ip[2:2]=66' 2>/dev/null | awk '{d=$5; sub(/:$/,"",d); print $3" > "d}' | sort | uniq -c | sort -rn | head -5 | tr '\n' ';')"
S "client-visible remote peers (udp 9001-9010): $(tcpdump -nn -r /tmp/wire.pcap udp 2>/dev/null | awk '{s=$3; d=$5; sub(/:$/,"",d); split(s,a,"."); split(d,b,"."); print a[1]"."a[2]"."a[3]"."a[4]; print b[1]"."b[2]"."b[3]"."b[4]}' | grep -vx "$LOCALIP" | sort | uniq -c | sort -rn | head -5 | tr '\n' ';')"
S "daemon journal tail: $(journalctl -u zp-client -n 8 --no-pager 2>&1 | cut -c1-140 | tr '\n' '|')"


# ---- speed and latency per level ----
SPIP=""; for i in 1 2 3 4 5; do SPIP=$(dig +short +time=8 +tries=1 @127.0.0.1 -p 5354 speed.cloudflare.com 2>/dev/null | grep -E '^[0-9.]+$' | head -1); [ -n "$SPIP" ] && break; sleep 2; done
R="--resolve speed.cloudflare.com:443:$SPIP"; U='https://speed.cloudflare.com/__down?bytes='
head -c 2000000 /dev/urandom > /tmp/up.bin
SP() { S "$1"; echo "$1" >> /tmp/speed.txt; }; rm -f /tmp/speed.txt
# med N ARGS...: the median of N requests, and how many of them succeeded
med() { local n=$1 f=$2; shift 2; for i in $(seq "$n"); do curl -s -m 90 $R -o /dev/null -w "%{http_code} $f\n" "$@"; done | sort -n -k2 | awk '$1==200{a[++n]=$2} END{printf "%s (%d ok)", n?a[int((n+1)/2)]:"-", n}'; }
OBJ=(); for i in $(seq 24); do OBJ+=(-o /dev/null "${U}40000"); done
# go LEVEL[:RATE]: connect at that level; without a rate the default of steady_rate applies
CFG=/root/.zero_protocol/config.toml
go() {
  HOME=/root timeout 60 /usr/local/bin/zero daemon --disconnect >/dev/null 2>&1; sleep 2
  touch $CFG; sed -i '/^steady_rate/d' $CFG; case $1 in *:*) sed -i "1i steady_rate = ${1#*:}" $CFG;; esac
  HOME=/root timeout 120 /usr/local/bin/zero daemon --connect "${1%%:*}" 2>&1 | tr '\n' ' '; sleep 4
}
for L in ${ZPL:-3 2 1 3}; do
  C=$(go "$L" | cut -c1-90)
  SP "level $L: $C | ping $(ping -c 10 -i 0.3 -W 5 1.1.1.1 2>&1 | tail -1)"
  SP "level $L: connect s $(med 5 '%{time_connect}' "${U}1000") | first byte s $(med 5 '%{time_starttransfer}' "${U}1000") | 100 KB page s $(med 5 '%{time_total}' "${U}100000")"
  T=$(for i in 1 2 3; do a=$(date +%s%N); curl -s -m 90 --http1.1 -Z --parallel-max 6 $R "${OBJ[@]}"; echo $(( ($(date +%s%N)-a)/1000000 )); done | sort -n | sed -n 2p)
  SP "level $L: 24 objects of 40 KB, 6 at once ms $T"
  SP "level $L: B/s: 5 MB down $(med $ZPQ '%{speed_download}' "${U}5000000") | SOCKS $(med 1 '%{speed_download}' --socks5-hostname 127.0.0.1:1080 "${U}5000000") | 20 MB down $(med 1 '%{speed_download}' "${U}20000000") | 2 MB up $(med $ZPQ '%{speed_upload}' --data-binary @/tmp/up.bin https://speed.cloudflare.com/__up)"
done
sleep 3; while read -r l; do S "SUMMARY $l"; sleep 1; done < /tmp/speed.txt
# ---- a person browsing, at each setting, while the guard, the exit and this client record their lines ----
if [ -n "$ZPB" ] && [ -s /tmp/record.py ]; then
  G=$(tcpdump -nn -c 1 -i "$IF" 'udp and dst portrange 9001-9010' 2>/dev/null | awk '{split($5,a,"."); print a[1]"."a[2]"."a[3]"."a[4]}')
  python3 /tmp/record.py client only "$G" & REC=$!
  # Files of 50 to 440 KB go up in between, one or two a minute.
  uploads() { RANDOM=11; while :; do sleep $((10 + RANDOM % 30)); head -c $((50000 + RANDOM * 12)) /dev/urandom > /tmp/up.x; curl -s -m 60 $R -o /dev/null --data-binary @/tmp/up.x https://speed.cloudflare.com/__up; done; }
  for L in $ZPB; do
    S "browse $L: $(go "$L" | cut -c1-140)"; S "browse $L start $(date +%s) guard $G"
    uploads & UPL=$!; RANDOM=$((PAGES_SEED = ${PAGES_SEED:-7} + 1)); END=$(( $(date +%s) + ZPBS )); PAGES=0; BAD=0
    while [ "$(date +%s)" -lt "$END" ]; do
      u=(); for i in $(seq $((2 + RANDOM % 7))); do u+=(-o /dev/null "${U}$((3000 + RANDOM * 3))"); done
      curl -s -m 60 --http1.1 -Z --parallel-max 6 $R -w '%{http_code}\n' "${u[@]}" > /tmp/codes; PAGES=$((PAGES + 1)); BAD=$((BAD + $(grep -vc '^200' /tmp/codes)))
      sleep $((1 + RANDOM % 9)).$((RANDOM % 10))
    done
    kill $UPL; S "browse $L stop $(date +%s) pages $PAGES, files that failed $BAD"
  done
  sleep 65; kill $REC
fi
go 3 >/dev/null

# ---- rollover test early if the next hourly boundary is 90 s to 30 min away (otherwise it runs at the very end) ----
if [ "$ZRO" = 1 ] && [ "$RO_DONE" = 0 ]; then
  NOW=$(date +%s); GAP=$(( ( (NOW/3600+1)*3600 ) - NOW ))
  if [ "$GAP" -ge 90 ] && [ "$GAP" -le 1500 ]; then rollover_test; RO_DONE=1; fi
fi
# ---- ADR 0047 checks on the client itself (issue 4): no STUN contact, no direct DHT seed pings, real Exit IP in --status ----
S "client journal THIS BOOT ONLY (journalctl -b; the journal persists across resets, an unscoped grep counts earlier runs): [stun] lines=$(journalctl -b -u zp-client --no-pager 2>/dev/null | grep -ac '\[stun\]'); [dht] bootstrap lines=$(journalctl -b -u zp-client --no-pager 2>/dev/null | grep -ac '\[dht\] bootstrap'); 'DHT: no direct bootstrap' lines=$(journalctl -b -u zp-client --no-pager 2>/dev/null | grep -ac 'no direct bootstrap'); boots in journal=$(journalctl --list-boots --no-pager 2>/dev/null | wc -l)"
S "status Exit IP line: $(HOME=/root timeout 20 /usr/local/bin/zero daemon --status 2>&1 | grep -a 'Exit IP\|Circuit' | tr '\n' ' ' | cut -c1-260)"

# ---- guard link inside real TLS 1.3 (port 8443) ----
HOME=/root timeout 60 /usr/local/bin/zero daemon --disconnect >/dev/null 2>&1; systemctl stop zp-client
cp /root/.zero_protocol/config.toml /tmp/config.bak 2>/dev/null
if grep -q '^use_real_tls' /root/.zero_protocol/config.toml 2>/dev/null; then sed -i 's/^use_real_tls.*/use_real_tls = true/' /root/.zero_protocol/config.toml; else sed -i '1i use_real_tls = true' /root/.zero_protocol/config.toml 2>/dev/null || echo 'use_real_tls = true' > /root/.zero_protocol/config.toml; fi
systemctl start zp-client; sleep 8
S "TLS guard link: $(HOME=/root timeout 120 /usr/local/bin/zero daemon --connect 3 2>&1 | tr '\n' ' ' | cut -c1-160) | $(curl -sS -m 20 https://1.1.1.1/cdn-cgi/trace 2>&1 | grep -E '^ip=|curl:' | tr '\n' ' ') | $(ss -tn state established '( dport = :8443 )' | tail -n +2 | wc -l) connection(s) to :8443 | $(journalctl -b -u zp-client --no-pager | grep -ac 'guard leg over real TLS')x logged"
HOME=/root timeout 60 /usr/local/bin/zero daemon --disconnect >/dev/null 2>&1; systemctl stop zp-client
if [ -f /tmp/config.bak ]; then cp /tmp/config.bak /root/.zero_protocol/config.toml; else rm -f /root/.zero_protocol/config.toml; fi
systemctl start zp-client; sleep 8; HOME=/root timeout 120 /usr/local/bin/zero daemon --connect 3 >/dev/null 2>&1; sleep 5

# ---- TUN stress (open issue 1): N sequential TCP fetches through zp0 with a zp0 capture; failed flows are matched to the capture by time ----
N=$ZPN
TMO=12
rm -f /tmp/zp0.pcap /tmp/stress.log /tmp/stress.fail
tcpdump -nn -i zp0 -s 96 -w /tmp/zp0.pcap "host 1.1.1.1" >/dev/null 2>&1 & ZT=$!
sleep 1
S "stress start epoch=$(date +%s) $(date -u +%H:%M:%S) N=$N timeout=${TMO}s binary=$(sha256sum /usr/local/bin/zero | cut -c1-8)"
FAIL=0
for i in $(seq 1 "$N"); do
  if [ $((i % 2)) = 1 ]; then U=http://1.1.1.1/; else U=https://1.1.1.1/cdn-cgi/trace; fi
  T0=$(date +%s.%N)
  R=$(curl -sS -m $TMO -o /dev/null -w 'code=%{http_code} conn=%{time_connect} tot=%{time_total}' "$U" 2>&1 | tr '\n' ' ')
  T1=$(date +%s.%N)
  echo "$i $T0 $T1 ${U%%/cdn*} $R" >> /tmp/stress.log
  case "$R" in *code=200*|*code=30[0-9]*) ;; *) FAIL=$((FAIL+1)); echo "$i $T0 $T1 ${U%%/cdn*}" >> /tmp/stress.fail; S "stress #$i FAIL start_epoch=${T0%.???????} ${U%%/cdn*} $(echo "$R" | cut -c1-60)";; esac
  sleep 1
done
# ---- forced-source-port phase (ADR 0048): the SOCKS5 bridge used to claim local ports 55000-58999, so a TUN flow bound there never got its SYN-ACK ----
FAILR=0
for i in $(seq 1 "$ZPR"); do
  P=$((55100 + (i * 173) % 3800))
  if [ $((i % 2)) = 1 ]; then U=http://1.1.1.1/; else U=https://1.1.1.1/cdn-cgi/trace; fi
  R=$(curl -sS -m $TMO --local-port $P -o /dev/null -w 'code=%{http_code} tot=%{time_total}' "$U" 2>&1 | tr '\n' ' ')
  case "$R" in *code=200*|*code=30[0-9]*) ;; *) FAILR=$((FAILR+1)); S "oldrange #$i FAIL port=$P ${U%%/cdn*} $(echo "$R" | cut -c1-60)";; esac
  sleep 1
done
S "oldrange done: $ZPR fetches with the source port forced into 55100-58899, $FAILR failed"
kill $ZT 2>/dev/null; sleep 1
S "stress done: $N fetches, $FAIL failed ($(sha256sum /usr/local/bin/zero | cut -c1-8))"
S "stress timing (successful fetches, s): $(grep -a 'code=\(200\|30[0-9]\)' /tmp/stress.log | sed 's/.*tot=\([0-9.]*\).*/\1/' | sort -n | awk '{a[NR]=$1} END{if(NR){i50=int(NR*0.5); if(i50<1)i50=1; i90=int(NR*0.9); if(i90<1)i90=1; printf "n=%d min=%s p50=%s p90=%s max=%s", NR, a[1], a[i50], a[i90], a[NR]}}')"
tcpdump -nn -tt -r /tmp/zp0.pcap > /tmp/zp0.txt 2>/dev/null
S "zp0 capture: $(wc -l < /tmp/zp0.txt) pkts; SYN out=$(grep -ac '> 1.1.1.1.*Flags \[S\],' /tmp/zp0.txt) SYN-ACK in=$(grep -ac '1.1.1.1\.[0-9]* > .*Flags \[S\.\]' /tmp/zp0.txt)"
# per failed fetch: SYNs sent and SYN-ACKs seen on zp0 inside [start-0.3, end+0.3]; then the first packets of the window
while read -r I A B U; do
  SYN=$(awk -v a="$A" -v b="$B" '$1>=a-0.3 && $1<=b+0.3 && /> 1\.1\.1\.1\.[0-9]+: Flags \[S\],/' /tmp/zp0.txt | wc -l)
  SYNACK=$(awk -v a="$A" -v b="$B" '$1>=a-0.3 && $1<=b+0.3 && /1\.1\.1\.1\.[0-9]+ > .*Flags \[S\.\]/' /tmp/zp0.txt | wc -l)
  ANY=$(awk -v a="$A" -v b="$B" '$1>=a-0.3 && $1<=b+0.3' /tmp/zp0.txt | wc -l)
  S "failed fetch #$I $U window: SYN out=$SYN SYN-ACK in=$SYNACK all pkts=$ANY | $(awk -v a="$A" -v b="$B" '$1>=a-0.3 && $1<=b+0.3 {printf "%.2f %s %s %s | ", $1-a, $3, $5, $7}' /tmp/zp0.txt | head -c 500)"
done < <(head -8 /tmp/stress.fail 2>/dev/null)
S "daemon warnings (this boot only): $(journalctl -b -u zp-client --no-pager 2>&1 | grep -ai 'warn\|error\|fail\|drop\|replay\|stale\|rebuild\|destroy\|discard' | grep -av 'tun read\|dht\|bootstrap' | tail -10 | cut -c40-200 | tr '\n' '|')"
S "wire: $(tcpdump -nn -r /tmp/wire.pcap 2>/dev/null | wc -l) pkts; lens: $(tcpdump -nn -e -r /tmp/wire.pcap 2>/dev/null | grep -ao 'length [0-9]*' | sort | uniq -c | sort -rn | head -4 | tr '\n' ';')"

# ---- hop-1 handshake failures: N x (disconnect, connect L3); counts "client_complete failed" per connect and prints the error text ----
if [ "${ZPC:-0}" -gt 0 ]; then
  S "cycles: $ZPC x (disconnect, connect L3) to count hop-1 handshake failures"
  for c in $(seq 1 "$ZPC"); do
    HOME=/root timeout 60 /usr/local/bin/zero daemon --disconnect >/dev/null 2>&1; sleep 3
    # independent cycles: the reputation store blacklists a relay after two failures (score 25 -> 15 -> 5), which turns one handshake failure into "no attempt" for every later cycle
    systemctl stop zp-client; rm -f /root/.zero_protocol/reputation.db; systemctl start zp-client; sleep 8
    T0=$(date +%s)
    OUT=$(HOME=/root timeout 120 /usr/local/bin/zero daemon --connect 3 2>&1 | tr '\n' ' ' | cut -c1-110)
    HSF=$(journalctl -b -u zp-client --since @$T0 --no-pager 2>/dev/null | grep -ac 'client_complete failed')
    S "cycle $c: connect took $(( $(date +%s)-T0 )) s, handshake failures during it=$HSF | $OUT"
    sleep 5
  done
  S "cycles done: client_complete failures this boot=$(journalctl -b -u zp-client --no-pager 2>/dev/null | grep -ac 'client_complete failed')"
  journalctl -b -u zp-client --no-pager 2>/dev/null | grep -a 'client_complete failed' | head -4 | cut -c40-420 | fold -w 190 | sed 's/^/ZPSTATUS[client] hsfail: /'
  journalctl -b -u zp-client --no-pager 2>/dev/null | grep -a -B3 -A2 'client_complete failed' | head -24 | cut -c40-230 | sed 's/^/ZPSTATUS[client] hsctx: /'
fi
if [ "$ZRO" = 1 ] && [ "$RO_DONE" = 0 ]; then rollover_test; fi

kill $PROBE_PID 2>/dev/null
# release containment so the VM is reachable (ssh) afterwards
S "disconnect: $(HOME=/root timeout 60 /usr/local/bin/zero daemon --disconnect 2>&1 | tr '\n' ' ')"
sleep 3
S "after disconnect, direct egress: $(curl -sS -m 10 -o /dev/null -w 'http=%{http_code}' http://1.1.1.1/ 2>&1 | head -c 100)"
S "client script finished"

