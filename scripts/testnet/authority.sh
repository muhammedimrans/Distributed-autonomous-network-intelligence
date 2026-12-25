#!/bin/bash
# The commit to run comes from metadata (zp-commit). When it changes, take the old binaries away first: relays and client poll for them.
WANT=$(curl -sf -m 10 -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/attributes/zp-commit)
[ "$WANT" = "$(cat /var/zp_built_commit 2>/dev/null)" ] || rm -f /srv/dist/zero-patched /srv/dist/SHA256SUMS-patched
# Zero Protocol testnet: authority + builder host (claude/v3-consolidation, commit from metadata). Idempotent: safe to re-run on reset.
exec > >(tee -a /var/log/zp-build.log) 2>&1
set -x
export DEBIAN_FRONTEND=noninteractive HOME=/root
mkdir -p /srv/dist /opt/zp
if [ ! -f /var/zp_build_done ]; then
  apt-get update -y
  apt-get install -y build-essential cmake pkg-config libssl-dev git curl ca-certificates python3 socat jq nftables
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
  . /root/.cargo/env
  git clone https://github.com/muhammedimrans/distributed-autonomous-network-intelligence /opt/src
  touch /var/zp_build_done
fi
. /root/.cargo/env
cd /opt/src
if [ "$WANT" != "$(cat /var/zp_built_commit 2>/dev/null)" ]; then
  systemctl stop zp-submit zp-merge zp-ta1 zp-ta2 zp-admin-da 2>/dev/null
  git fetch -q origin && git checkout -q -f "$WANT" && cargo build --release --locked --bin zero --features authority-live || { echo "ZPSTATUS ERROR build of $WANT failed"; exit 1; }
  echo "$WANT" > /var/zp_built_commit
fi
install -m 755 target/release/zero /usr/local/bin/zero
cp -f target/release/zero /srv/dist/zero
(cd /srv/dist && sha256sum zero > SHA256SUMS && cp -f zero zero-patched && sha256sum zero-patched > SHA256SUMS-patched)
echo "ZPSTATUS binary $(cut -c1-16 /srv/dist/SHA256SUMS) built from $(git -C /opt/src rev-parse --short HEAD)"
cat > /opt/zp/stage2.sh <<'ZP_STAGE2_EOF'
#!/bin/bash
# Zero Protocol testnet - authority stack (Admin DA, TA1, TA2, merger) + descriptor intake + artifact server. Idempotent.
set -u
: "${A:=/opt/zero/authority}" "${BIN:=/usr/local/bin/zero}" "${PK:=/opt/src/target/release/examples/zp_pubkeys}"
: "${USE_SYSTEMD:=1}" "${DIST:=/srv/dist}" "${INTAKE:=/srv/intake}" "${ZPDIR:=/opt/zp}" "${AUTH_USER:=zero-authority}" "${PORT_DIST:=8000}" "${PORT_INTAKE:=8001}"
mkdir -p "$A/keys" "$A/config" "$A/logs" "$A/state/admin-da-01" "$A/state/trust-anchor-01" "$A/state/trust-anchor-02" "$A/state/merge" "$DIST" "$INTAKE" "$ZPDIR"
if [ "$USE_SYSTEMD" = 1 ]; then id "$AUTH_USER" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$AUTH_USER"; fi

if [ ! -f "$A/keys/admin-da-01.key.toml" ]; then
  "$BIN" admin-da keygen --out "$A/keys/admin-da-01.key.toml" --key-id admin-da-01 || exit 1
  "$BIN" trust-anchor keygen --out "$A/keys/trust-anchor-01.key.toml" --key-id trust-anchor-01 || exit 1
  "$BIN" trust-anchor keygen --out "$A/keys/trust-anchor-02.key.toml" --key-id trust-anchor-02 || exit 1
fi
chmod 600 "$A"/keys/*.toml; chmod 700 "$A/keys"

roster_block() { "$BIN" roster "$1" "$2"; }   # <table> <key file>
ADMIN_R=$(roster_block admin_roster "$A/keys/admin-da-01.key.toml")
TRUST_R="$(roster_block trust_roster "$A/keys/trust-anchor-01.key.toml")

$(roster_block trust_roster "$A/keys/trust-anchor-02.key.toml")"
[ -n "$ADMIN_R" ] && [ -n "$TRUST_R" ] || { echo "ZPSTATUS ERROR roster derivation failed"; exit 1; }

cat > "$A/config/admin-da.toml" <<EOF
authority_id = "admin-da-01"
key_path = "$A/keys/admin-da-01.key.toml"
admin_k = 1
submission_bind = "127.0.0.1:8091"
vote_export_bind = "127.0.0.1:8092"
measurement_export_bind = "127.0.0.1:8093"
probe_fingerprints = []
probe_interval_secs = 60
state_dir = "$A/state/admin-da-01"

$ADMIN_R
EOF
mk_ta() { # <name> <id> <partial-port> <extra...>
cat > "$A/config/$1.toml" <<EOF
authority_id = "$2"
signer_key_paths = ["$A/keys/$2.key.toml"]
admin_k = 1
trust_k = 2
admin_vote_endpoints = ["http://127.0.0.1:8092/vote"]
admin_measurement_endpoints = []
publication_bind = "127.0.0.1:0"
partial_signing = true
partial_signing_bind = "127.0.0.1:$3"
partial_endpoints = []
reconstruct_from_url = "http://127.0.0.1:8096/api/v1/consensus"
state_dir = "$A/state/$2"

$ADMIN_R

$TRUST_R
EOF
}
mk_ta ta1 trust-anchor-01 8094
mk_ta ta2 trust-anchor-02 8095
cat > "$A/config/merge.toml" <<EOF
authority_id = "trust-anchor-01"
signer_key_paths = ["$A/keys/trust-anchor-01.key.toml"]
admin_k = 1
trust_k = 2
admin_vote_endpoints = []
admin_measurement_endpoints = []
partial_signing = true
partial_signing_bind = "127.0.0.1:0"
partial_endpoints = ["http://127.0.0.1:8094/partial", "http://127.0.0.1:8095/partial"]
publication_bind = "0.0.0.0:8096"
min_relays = 4
state_dir = "$A/state/merge"

$ADMIN_R

$TRUST_R
EOF
[ "$USE_SYSTEMD" = 1 ] && chown -R "$AUTH_USER:$AUTH_USER" "$A" && chmod 700 "$A/keys"

# trust roots every node and client must pin: the two trust anchors, k=2
{ echo "k = 2"; echo; roster_block authorities "$A/keys/trust-anchor-01.key.toml"; roster_block authorities "$A/keys/trust-anchor-02.key.toml"; } > "$DIST/dirauth_roots.toml"

# descriptor intake (internal VPC only; firewall does not expose 8001) + submitter loop
cat > "$ZPDIR/intake.py" <<'PY'
import http.server, os, re, sys
D = sys.argv[1]; PORT = int(sys.argv[2])
class H(http.server.BaseHTTPRequestHandler):
    def do_PUT(self):
        m = re.fullmatch(r"/desc/(guard|mix1|mix2|exit)", self.path)
        n = int(self.headers.get("Content-Length", "0"))
        if not m or n <= 0 or n > 200000:
            self.send_response(400); self.end_headers(); return
        data = self.rfile.read(n); t = f"{D}/{m.group(1)}.json.tmp"
        open(t, "wb").write(data); os.replace(t, f"{D}/{m.group(1)}.json")
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
PY
cat > "$ZPDIR/submit-loop.sh" <<EOF
#!/bin/bash
while true; do
  for f in $INTAKE/*.json; do
    [ -f "\$f" ] || continue
    r=\$(basename "\$f" .json); h=\$(sha256sum "\$f" | cut -d' ' -f1)
    [ "\$(cat $INTAKE/\$r.done 2>/dev/null)" = "\$h" ] && continue
    d=/tmp/zp-ctx-\$r; rm -rf "\$d"; mkdir -p "\$d/.zero_protocol"; cp "\$f" "\$d/.zero_protocol/descriptor.json"
    if HOME="\$d" $BIN node submit-descriptor --admin-da http://127.0.0.1:8091/submit; then echo "\$h" > $INTAKE/\$r.done; echo "ZPSTATUS submitted \$r"; else echo "ZPSTATUS submit-FAILED \$r"; fi
    rm -rf "\$d"
  done
  sleep 5
done
EOF
cat > "$ZPDIR/status-loop.sh" <<'EOF'
#!/bin/bash
while true; do
  c=$(curl -s -m 5 http://127.0.0.1:8096/api/v1/consensus || true)
  echo "ZPSTATUS consensus: $(printf '%s' "$c" | python3 -c 'import sys,json
try:
    d=json.load(sys.stdin); print("period=%s relays=%d" % (d.get("period"), len(d.get("relays",[]))))
except Exception as e: print("none yet")')"
  sleep 30
done
EOF
chmod 755 "$ZPDIR"/*.sh

if [ "$USE_SYSTEMD" = 1 ]; then
  unit() { # <name> <user> <exec>
    local con=""; case "$1" in zp-dist|zp-intake) ;; *) con="StandardOutput=journal+console\nStandardError=journal+console\n";; esac
    printf "[Unit]\nDescription=%s\nAfter=network-online.target\n[Service]\nUser=%s\nExecStart=%s\nRestart=on-failure\nRestartSec=3\n${con}[Install]\nWantedBy=multi-user.target\n" "$1" "$2" "$3" > "/etc/systemd/system/$1.service"
  }
  unit zp-admin-da "$AUTH_USER" "$BIN admin-da start --config $A/config/admin-da.toml"
  unit zp-ta1 "$AUTH_USER" "$BIN trust-anchor partial-sign --config $A/config/ta1.toml"
  unit zp-ta2 "$AUTH_USER" "$BIN trust-anchor partial-sign --config $A/config/ta2.toml"
  unit zp-merge "$AUTH_USER" "$BIN trust-anchor merge-start --config $A/config/merge.toml --interval-secs 10"
  unit zp-dist root "/usr/bin/python3 -m http.server $PORT_DIST --directory $DIST --bind 0.0.0.0"
  unit zp-intake root "/usr/bin/python3 $ZPDIR/intake.py $INTAKE $PORT_INTAKE"
  unit zp-submit root "$ZPDIR/submit-loop.sh"
  unit zp-status root "$ZPDIR/status-loop.sh"
  systemctl daemon-reload
  systemctl enable --now zp-admin-da; sleep 3
  systemctl enable --now zp-ta1 zp-ta2; sleep 3
  systemctl enable --now zp-merge zp-dist zp-intake zp-submit zp-status
else
  mkdir -p "$A/pids"
  run() { nohup "$@" >> "$A/logs/$1.log" 2>&1 & echo $! >> "$A/pids/all"; }
  nohup "$BIN" admin-da start --config "$A/config/admin-da.toml" >> "$A/logs/admin-da.log" 2>&1 & echo $! >> "$A/pids/all"; sleep 3
  nohup "$BIN" trust-anchor partial-sign --config "$A/config/ta1.toml" >> "$A/logs/ta1.log" 2>&1 & echo $! >> "$A/pids/all"
  nohup "$BIN" trust-anchor partial-sign --config "$A/config/ta2.toml" >> "$A/logs/ta2.log" 2>&1 & echo $! >> "$A/pids/all"; sleep 3
  nohup "$BIN" trust-anchor merge-start --config "$A/config/merge.toml" --interval-secs 10 >> "$A/logs/merge.log" 2>&1 & echo $! >> "$A/pids/all"
  nohup python3 "$ZPDIR/intake.py" "$INTAKE" "$PORT_INTAKE" >/dev/null 2>&1 & echo $! >> "$A/pids/all"
  nohup "$ZPDIR/submit-loop.sh" >> "$A/logs/submit.log" 2>&1 & echo $! >> "$A/pids/all"
fi
echo "ZPSTATUS authority stack started"
ZP_STAGE2_EOF
bash /opt/zp/stage2.sh
echo "ZPSTATUS authority startup script finished"
