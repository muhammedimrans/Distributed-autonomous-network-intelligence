#!/bin/bash
# Zero Protocol testnet relay (guard|mix|exit). Driven by instance metadata: zp-role zp-port zp-label zp-authority-ip.
exec > >(tee -a /var/log/zp-relay.log) 2>&1
set -x
export DEBIAN_FRONTEND=noninteractive
MD=http://metadata.google.internal/computeMetadata/v1/instance
md() { curl -sf -H 'Metadata-Flavor: Google' "$MD/$1"; }
ROLE=$(md attributes/zp-role); PORT=$(md attributes/zp-port); LABEL=$(md attributes/zp-label); AUTH=$(md attributes/zp-authority-ip)
EXTIP=$(md network-interfaces/0/access-configs/0/external-ip)
echo "ZPSTATUS[$LABEL] start role=$ROLE port=$PORT extip=$EXTIP authority=$AUTH"
apt-get update -y; apt-get install -y curl socat jq python3 nftables iproute2 tcpdump ca-certificates

if [ ! -f /var/zp_node_done ]; then
  for i in $(seq 1 90); do
    curl -sf -m 5 "http://$AUTH:8000/SHA256SUMS" -o /tmp/SHA256SUMS && curl -sf -m 5 "http://$AUTH:8000/dirauth_roots.toml" -o /tmp/dirauth_roots.toml && break
    echo "ZPSTATUS[$LABEL] waiting for authority artifacts ($i)"; sleep 10
  done
  [ -s /tmp/dirauth_roots.toml ] || { echo "ZPSTATUS[$LABEL] ERROR no authority artifacts"; exit 1; }
  curl -sf -m 120 "http://$AUTH:8000/zero" -o /tmp/zero || { echo "ZPSTATUS[$LABEL] ERROR binary download"; exit 1; }
  (cd /tmp && sha256sum -c SHA256SUMS) || { echo "ZPSTATUS[$LABEL] ERROR sha256 mismatch"; exit 1; }
  install -m 755 /tmp/zero /usr/local/bin/zero
  id zero >/dev/null 2>&1 || useradd -r -m -d /home/zero -s /usr/sbin/nologin zero
  mkdir -p /home/zero/.zero_protocol && cp /tmp/dirauth_roots.toml /home/zero/.zero_protocol/dirauth_roots.toml
fi

# optional (metadata zp-use-patched=1): run the PATCHED binary the authority built (/srv/dist/zero-patched). Runs on every boot, so a
# reset picks up a newer patched binary even though the install block above is guarded by /var/zp_node_done.
if [ "$(md attributes/zp-use-patched || true)" = "1" ]; then
  for i in $(seq 1 60); do
    curl -sf -m 5 "http://$AUTH:8000/SHA256SUMS-patched" -o /tmp/SHA256SUMS-patched && curl -sf -m 5 "http://$AUTH:8000/zero-patched" -o /tmp/zero-patched -m 120 && (cd /tmp && sha256sum -c SHA256SUMS-patched) && break
    echo "ZPSTATUS[$LABEL] waiting for patched binary ($i)"; sleep 10
  done
  if (cd /tmp && sha256sum -c SHA256SUMS-patched >/dev/null 2>&1); then
    systemctl stop zero-$ROLE 2>/dev/null || true
    install -m 755 /tmp/zero-patched /usr/local/bin/zero
    echo "ZPSTATUS[$LABEL] PATCHED relay binary installed ($(sha256sum /usr/local/bin/zero | cut -c1-16))"
  else echo "ZPSTATUS[$LABEL] ERROR patched binary unavailable; staying on the stock binary"; fi
fi

# what the current installer puts into the unit
sysctl -w net.core.rmem_max=4194304

# local forwarder: loopback http is the only plaintext directory URL the client accepts
cat > /etc/systemd/system/zp-dirfwd.service <<EOF
[Unit]
Description=zp directory forwarder
After=network-online.target
[Service]
ExecStart=/usr/bin/socat TCP-LISTEN:8096,bind=127.0.0.1,fork,reuseaddr TCP:$AUTH:8096
Restart=always
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload; systemctl enable --now zp-dirfwd

# identity encrypted at rest: the unit reads the same passphrase from /etc/zero_protocol/env
if [ ! -f /etc/zero_protocol/env ]; then
  set +x; mkdir -p /etc/zero_protocol; (umask 077; echo "ZERO_KEY_PASSPHRASE=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')" > /etc/zero_protocol/env); set -x
fi
set +x; set -a; . /etc/zero_protocol/env; set +a; set -x
if [ "$ROLE" != "client" ] && [ ! -f /var/zp_node_done ]; then
  HOME=/home/zero /usr/local/bin/zero node install --type "$ROLE" --bind "0.0.0.0:$PORT" --announce "$EXTIP:$PORT" --dir http://127.0.0.1:8096 || { echo "ZPSTATUS[$LABEL] ERROR node install"; exit 1; }
  chown -R zero:zero /home/zero
  for i in $(seq 1 30); do
    curl -sf -m 10 -X PUT --data-binary @/home/zero/.zero_protocol/descriptor.json "http://$AUTH:8001/desc/$LABEL" && { echo "ZPSTATUS[$LABEL] descriptor delivered"; break; }
    sleep 10
  done
  touch /var/zp_node_done
fi
if [ "$ROLE" != "client" ]; then
  # boot-order fix: systemd may have auto-started the relay before zp-dirfwd was listening; the consensus fetch is non-fatal,
  # so such a relay runs with NO consensus tip and silently drops every handshake. Wait for the forwarder, then (re)start.
  systemctl daemon-reload; systemctl enable "zero-$ROLE.service"
  for i in $(seq 1 20); do curl -sf -m 3 -o /dev/null http://127.0.0.1:8096/api/v1/consensus && break; sleep 3; done
  systemctl restart "zero-$ROLE.service"; sleep 5
  systemctl is-active "zero-$ROLE.service" && echo "ZPSTATUS[$LABEL] zero-$ROLE.service active" || { echo "ZPSTATUS[$LABEL] zero-$ROLE.service NOT active"; journalctl -u "zero-$ROLE.service" -n 25 --no-pager; }
  ss -lunp 2>/dev/null | grep ":$PORT " | sed "s/^/ZPSTATUS[$LABEL] udp-listen: /"
  # settle fix: the consensus tip is part of the handshake transcript hash (consensus_hash), so every hop must hold the SAME tip.
  # This relay may have loaded a tip that predates the other relays' admission. Once the consensus lists >=4 relays, reload it once.
  N=0
  for i in $(seq 1 240); do
    N=$(curl -s -m 5 http://127.0.0.1:8096/api/v1/consensus | python3 -c 'import sys,json
try: print(len(json.load(sys.stdin).get("relays",[])))
except Exception: print(0)')
    [ "$N" -ge 4 ] && break; sleep 3
  done
  echo "ZPSTATUS[$LABEL] consensus relays=$N -> reloading the settled tip"
  systemctl restart "zero-$ROLE.service"; sleep 5
  systemctl is-active "zero-$ROLE.service" && echo "ZPSTATUS[$LABEL] zero-$ROLE.service active (settled tip)"
fi

# ---- optional wire capture (metadata zp-capture=1): the guard sees both client<->guard and guard<->mix links ----
CAP=$(md attributes/zp-capture || true)
if [ "$CAP" = "1" ]; then
  apt-get install -y python3-numpy tcpdump >/dev/null 2>&1
  mkdir -p /opt/zp /var/zp/cap
  cat > /opt/zp/analyze_cap.py <<'ZP_AN_EOF'
#!/usr/bin/env python3
"""Two-consecutive-links check (CLAUDE.md proof test) on a guard-side pcap, v3: compares the 1280 B PAYLOAD only (as the repo test does), reports the 40 B header separately.
Usage: analyze_cap.py <pcap> <local_ip> <relay_ip,relay_ip,...> [label]
Link A = client<->guard, link B = guard<->mix. Forward: A_in (client->guard) vs B_out (guard->mix);
return: B_in vs A_out. Cells are UDP payloads of exactly 1320 bytes."""
import sys, struct, hashlib, collections, socket
import numpy as np

CELL = 1320
HDR = 40   # transport 16 B + routing 24 B (spec/wire.md); the CLAUDE.md proof test compares the 1280 B payload only
PAY = CELL - HDR
RANDOM_MATCH = 1.0 / 256

def read_pcap(path):
    d = open(path, "rb").read()
    if len(d) < 24: return []
    magic = struct.unpack("<I", d[:4])[0]
    if magic in (0xa1b2c3d4, 0xa1b23c4d): e = "<"
    elif struct.unpack(">I", d[:4])[0] in (0xa1b2c3d4, 0xa1b23c4d): e = ">"
    else: return []
    nano = struct.unpack(e + "I", d[:4])[0] == 0xa1b23c4d
    link = struct.unpack(e + "I", d[20:24])[0]
    off, out = 24, []
    while off + 16 <= len(d):
        s, f, cl, ol = struct.unpack(e + "IIII", d[off:off + 16]); off += 16
        pkt = d[off:off + cl]; off += cl
        if len(pkt) < cl: break
        ts = s + f / (1e9 if nano else 1e6)
        if link == 1: ip0 = 14; ok = len(pkt) > 14 and pkt[12:14] == b"\x08\x00"
        elif link == 113: ip0 = 16; ok = len(pkt) > 16 and pkt[14:16] == b"\x08\x00"
        else: continue
        if not ok or len(pkt) < ip0 + 20: continue
        ihl = (pkt[ip0] & 0xF) * 4
        if pkt[ip0 + 9] != 17 or len(pkt) < ip0 + ihl + 8: continue
        src = socket.inet_ntoa(pkt[ip0 + 12:ip0 + 16]); dst = socket.inet_ntoa(pkt[ip0 + 16:ip0 + 20])
        sp, dp, ul = struct.unpack(">HHH", pkt[ip0 + ihl:ip0 + ihl + 6])
        plen = ul - 8
        out.append((ts, src, sp, dst, dp, plen, pkt[ip0 + ihl + 8:ip0 + ihl + 8 + plen]))
    return out

def ranges(idx):
    """group sorted positions into [(start, end)]"""
    out = []
    for i in idx:
        if out and i == out[-1][1] + 1: out[-1][1] = int(i)
        else: out.append([int(i), int(i)])
    return out

def main():
    path, local, relays = sys.argv[1], sys.argv[2], set(x for x in sys.argv[3].split(",") if x)
    label = sys.argv[4] if len(sys.argv) > 4 else path
    pk = read_pcap(path)
    cls = collections.defaultdict(list)       # class -> [(ts, payload)]
    sizes = collections.defaultdict(collections.Counter)
    odd = collections.Counter()
    for ts, s, sp, d, dp, plen, pl in pk:
        out = (s == local); remote = d if out else s
        link = "B" if remote in relays else "A"
        c = link + ("_out" if out else "_in")
        sizes[c][plen] += 1
        if plen == CELL and len(pl) == CELL: cls[c].append((ts, pl))
        else: odd[(c, plen, remote, pl[:4].hex())] += 1
    P = lambda m: print("ZPSTATUS[cap] " + m, flush=True)
    P(f"file={label} datagrams={len(pk)} " + " ".join(f"{c}={sum(v.values())}" for c, v in sorted(sizes.items())))
    for (c, plen, remote, h), n in odd.most_common(6):
        P(f"non-cell datagram: class={c} len={plen} peer={remote} first4={h} count={n}")

    # --- per-class fixed-field scan: positions where one byte value dominates (random: ~0.4-0.8 %) ---
    for c in ("A_in", "A_out", "B_in", "B_out"):
        L = cls.get(c, [])
        if len(L) < 200: continue
        M = np.frombuffer(b"".join(p for _, p in L), dtype=np.uint8).reshape(len(L), CELL)
        top = np.zeros(CELL); val = np.zeros(CELL, dtype=int)
        for j in range(CELL):
            bc = np.bincount(M[:, j], minlength=256); k = int(bc.argmax()); top[j] = bc[k] / len(L); val[j] = k
        pos = np.where(top > 0.05)[0]
        desc = "; ".join(f"[{a}-{b}] e.g. pos{a}=0x{val[a]:02x} in {100*top[a]:.0f}%" for a, b in ranges(pos)[:8])
        P(f"fixed-field scan {c}: {len(L)} cells, {len(pos)}/{CELL} positions with a dominant byte (>5%)" + (": " + desc if len(pos) else " (none: looks uniformly random)"))

    TYPE_NAMES = {0x01: "CREATE", 0x02: "EXTEND", 0x03: "DATA", 0x04: "KEEPALIVE", 0x05: "DESTROY", 0x06: "PADDING", 0x07: "LOOP",
                  0x81: "CREATED", 0x82: "EXTENDED"}
    for c in ("A_in", "A_out", "B_in", "B_out"):
        if cls.get(c):
            tc = collections.Counter(p[1] for _, p in cls[c])
            P(f"cell types {c}: " + ", ".join(f"{TYPE_NAMES.get(t, hex(t))}=0x{t:02x}:{n}" for t, n in tc.most_common(6)))

    def compare(a, b, name, types=None, exclude=False):
        A, B = cls.get(a, []), cls.get(b, [])
        if types is not None:
            keep = (lambda p: p[1] not in types) if exclude else (lambda p: p[1] in types)
            A = [(t, p) for t, p in A if keep(p)]; B = [(t, p) for t, p in B if keep(p)]
        if len(A) < 20 or len(B) < 20:
            P(f"{name}: SKIPPED (too few cells: {a}={len(A)} {b}={len(B)})"); return None
        ha = {hashlib.sha256(p[HDR:]).digest() for _, p in A}; hb = {hashlib.sha256(p[HDR:]).digest() for _, p in B}
        ident = len(ha & hb)    # identical PAYLOAD on both links = payload forwarded unchanged = no onion layer
        Bt = np.array([t for t, _ in B]); Bm = np.frombuffer(b"".join(p for _, p in B), dtype=np.uint8).reshape(len(B), CELL)
        step = max(1, len(A) // 300); tot = 0.0; n = 0; worst = 0.0; col = np.zeros(PAY); near = 0; best = None
        for t, p in A[::step]:
            lo, hi = np.searchsorted(Bt, t - 2.0), np.searchsorted(Bt, t + 2.0)
            if hi - lo < 1: continue
            eq = (Bm[lo:hi] == np.frombuffer(p, dtype=np.uint8))
            pe = eq[:, HDR:]
            m = pe.sum(axis=1) / PAY
            col += pe.sum(axis=0); tot += float(m.sum()); n += len(m); near += int((m > 0.5).sum())
            k = int(m.argmax())
            if float(m[k]) > worst: worst = float(m[k]); best = (p, Bm[lo + k].tobytes())
        if n == 0: P(f"{name}: SKIPPED (no time-overlapping cells)"); return None
        diff = 100.0 * (1.0 - tot / n)
        ok = diff > 99.0 and ident == 0 and 100*(1-worst) > 95.0
        P(f"{name}: cells {len(A)} vs {len(B)}; identical payloads={ident}; PAYLOAD positions differing={diff:.4f}% over {n} pairs (random expectation {100*(1-RANDOM_MATCH):.2f}%); best-matching pair differs in {100*(1-worst):.2f}%; pairs matching >50%: {near} -> {'PASS' if ok else 'FAIL'}")
        if best is not None and worst > 0.05:
            ba, bb = best
            nd = [x for x in range(HDR, CELL) if ba[x] != bb[x]]
            P(f"  best pair: types A=0x{ba[1]:02x} B=0x{bb[1]:02x}; payload differs at {len(nd)} positions {nd[:6]}; zero bytes in A payload={sum(1 for x in ba[HDR:] if x == 0)/PAY:.2f}; flags A={ba[2:4].hex()} B={bb[2:4].hex()}; header_mac A={ba[8:16].hex()} B={bb[8:16].hex()}")
        rate = col / n
        hot = np.where(rate > 5 * RANDOM_MATCH)[0]
        P(f"  payload positional profile: excess matching bytes per pair vs random = {float(rate.sum() - PAY * RANDOM_MATCH):.2f}; payload positions matching >5x random: {len(hot)}" + ("; " + "; ".join(f"[{x+HDR}-{y+HDR}] rate~{100*float(rate[x:y+1].mean()):.0f}%" for x, y in ranges(hot)[:8]) if len(hot) else ""))
        return ok
    DATA = {0x03}
    res = {}
    for a, b, nm in (("A_in", "B_out", "forward  client->guard vs guard->mix"), ("B_in", "A_out", "return   mix->guard vs guard->client")):
        res[nm + " ALL"] = compare(a, b, nm + " [all cell types]")
        res[nm + " DATA"] = compare(a, b, nm + " [DATA cells 0x03 only]", DATA)
        res[nm + " OTHER"] = compare(a, b, nm + " [non-DATA link-level cells]", DATA, exclude=True)
    L = cls.get("A_in", [])
    if len(L) >= 400:
        M = np.frombuffer(b"".join(p[HDR:] for _, p in L[:2000]), dtype=np.uint8).reshape(-1, PAY)
        rng = np.random.default_rng(1); i = rng.integers(0, len(M), 400); j = rng.integers(0, len(M), 400)
        k = i != j; eq = (M[i[k]] == M[j[k]])
        P(f"baseline same-link A_in vs A_in payload (random pairs): differing={100*(1-eq.mean()):.4f}% (uniform random would be {100*(1-RANDOM_MATCH):.2f}%)")
    d = [v for k, v in res.items() if k.endswith(" DATA") and v is not None]
    o = [v for k, v in res.items() if k.endswith(" OTHER") and v is not None]
    if any(v is False for v in o): P("NOTE: non-DATA link-level cells (keepalive/padding/cover) look near-identical across links; see best pair lines above")
    # --- ADR 0047 handshake-leak check: does a handshake payload cross the guard unchanged? (pre-fix: yes for hop 2) ---
    def pairs(a, ta, b, tb):
        A = [(t, p) for t, p in cls.get(a, []) if p[1] == ta]; B = [(t, p) for t, p in cls.get(b, []) if p[1] == tb]
        hit = 0
        for t, p in A:
            if any(abs(t - u) < 2.0 and q[HDR:] == p[HDR:] for u, q in B): hit += 1
        return hit, len(A), len(B)
    h1, n1a, n1b = pairs("A_in", 0x02, "B_out", 0x01)
    h2, n2a, n2b = pairs("B_in", 0x81, "A_out", 0x82)
    h3, n3a, n3b = pairs("A_in", 0x02, "B_out", 0x02)
    P(f"handshake-leak check: client EXTEND(0x02, A_in={n1a}) == guard CREATE(0x01, B_out={n1b}) identical payloads: {h1}; "
      f"mix CREATED(0x81, B_in={n2a}) == guard EXTENDED(0x82, A_out={n2b}) identical: {h2}; client EXTEND == guard EXTEND(B_out={n3b}) identical: {h3}"
      + ("  => LEAK" if (h1 or h2 or h3) else ("  => no handshake payload crosses the guard unchanged" if (n1a or n2a) else "  (no handshake cells in this window)")))
    # --- per-circuit DATA activity on the client<->guard link, per second (A_in = client->guard fwd, A_out = guard->client ret) ---
    import time as _t
    act = collections.defaultdict(lambda: collections.defaultdict(lambda: [0, 0]))
    for c, ix in (("A_in", 0), ("A_out", 1)):
        for ts, p in cls.get(c, []):
            if p[1] == 0x03: act[p[16:24].hex()[:6]][int(ts)][ix] += 1
    for cid, per in sorted(act.items()):
        P(f"circuit {cid} DATA cells per second (mm:ss fwd/ret): " + " ".join(f"{_t.strftime('%M:%S', _t.gmtime(s))} {v[0]}/{v[1]}" for s, v in sorted(per.items())))
    P("RESULT (DATA cells, the CLAUDE.md proof test) " + ("NO-DATA" if not d else ("PASS" if all(d) else "FAIL")))
main()
ZP_AN_EOF
  RIPS=$(md attributes/zp-relay-ips || true); LIP=$(md network-interfaces/0/ip)
  IFACE=$(ip -o -4 route show to default | awk '{print $5}' | head -1)
  cat > /etc/systemd/system/zp-cap.service <<ZP_UNIT_EOF
[Unit]
Description=zp guard wire capture
After=network-online.target
[Service]
ExecStart=/bin/sh -c 'exec tcpdump -Z root -nn -i $IFACE -s 1400 -G 60 -w /var/zp/cap/cap-%%H%%M%%S.pcap "udp and portrange 9001-9004"'
Restart=always
[Install]
WantedBy=multi-user.target
ZP_UNIT_EOF
  cat > /opt/zp/cap-loop.sh <<ZP_LOOP_EOF
#!/bin/bash
while true; do
  ls -1 /var/zp/cap/cap-*.pcap 2>/dev/null | sort | head -n -1 | while read f; do
    [ -f "\$f.done4" ] && continue
    python3 /opt/zp/analyze_cap.py "\$f" "$LIP" "$RIPS" "\$(basename \$f)" 2>&1 | grep -a 'ZPSTATUS'
    touch "\$f.done4"
  done
  find /var/zp/cap -mmin +60 -type f -delete 2>/dev/null
  sleep 20
done
ZP_LOOP_EOF
  chmod 755 /opt/zp/cap-loop.sh
  cat > /etc/systemd/system/zp-cap-an.service <<ZP_UNIT2_EOF
[Unit]
Description=zp capture analysis
After=zp-cap.service
[Service]
ExecStart=/opt/zp/cap-loop.sh
StandardOutput=journal+console
StandardError=journal+console
Restart=always
[Install]
WantedBy=multi-user.target
ZP_UNIT2_EOF
  systemctl daemon-reload; systemctl enable zp-cap zp-cap-an; systemctl restart zp-cap zp-cap-an   # restart: units already started at boot would keep running the OLD analyzer
  echo "ZPSTATUS[$LABEL] wire capture running on $IFACE (local $LIP, relays $RIPS)"
fi
# ---- optional (metadata zp-record, zp-record-args): play the observer of this server's line (record.py) ----
if md attributes/zp-record-args >/dev/null; then
  mkdir -p /opt/zp; md attributes/zp-record > /opt/zp/record.py
  printf '[Unit]\nDescription=zp line recorder\n[Service]\nExecStart=/usr/bin/python3 /opt/zp/record.py %s\nRestart=always\n[Install]\nWantedBy=multi-user.target\n' "$LABEL $(md attributes/zp-record-args)" > /etc/systemd/system/zp-record.service
  systemctl daemon-reload; systemctl enable zp-record; systemctl restart zp-record
fi
# ---- optional (metadata zp-watch-ip, on the exit): does the client's address ever get here? ----
WATCH=$(md attributes/zp-watch-ip || true)
if [ -n "$WATCH" ]; then
  mkdir -p /opt/zp
  cat > /opt/zp/watch.py <<'ZP_W_EOF'
import collections, socket, sys, time
want = [socket.inet_aton(a) for a in sys.argv[1].split(",")]
s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.ntohs(3))
s.settimeout(1)
cells, packets, found, last = collections.Counter(), 0, 0, time.time()
while True:
    try:
        p, a = s.recvfrom(65535)
    except TimeoutError:
        p = b""
    if len(p) >= 28 and p[0] >> 4 == 4:
        packets += 1
        found += any(w in p for w in want)
        head = (p[0] & 15) * 4
        if a[2] != socket.PACKET_OUTGOING and p[9] == 17 and len(p) - head - 8 == 1320:
            cells[socket.inet_ntoa(p[12:16])] += 1
    if time.time() - last > 60:
        last = time.time()
        print("ZPSTATUS[exit] watch: %d packets, %d with the client's address; cells come from %s" % (packets, found, dict(cells)), flush=True)
ZP_W_EOF
  printf '[Unit]\nDescription=zp watch for the client address\n[Service]\nExecStart=/usr/bin/python3 /opt/zp/watch.py %s\nStandardOutput=journal+console\nRestart=always\n[Install]\nWantedBy=multi-user.target\n' "$WATCH" > /etc/systemd/system/zp-watch.service
  systemctl daemon-reload; systemctl enable zp-watch; systemctl restart zp-watch
fi
cat > /etc/systemd/system/zp-jlog.service <<ZP_J_EOF
[Unit]
Description=relay consensus lines to the console
After=zero-$ROLE.service
[Service]
ExecStart=/bin/bash -c 'journalctl -f -n 40 -o short-precise -u zero-$ROLE | grep --line-buffered -aE "accepted: period|refresh failed|Mix   :|TLS 1.3 guard|Relay ready|panicked|cannot start" | cut -c1-230 | sed -u "s/^/ZPSTATUS[$LABEL] j: /"'
StandardOutput=journal+console
Restart=always
[Install]
WantedBy=multi-user.target
ZP_J_EOF
systemctl daemon-reload; systemctl enable --now zp-jlog
echo "ZPSTATUS[$LABEL] seeds stored encrypted: $(python3 -c 'import re;t=open("/home/zero/.zero_protocol/node.toml").read();print([ (k,len(v)//2) for k,v in re.findall(r"(\w+_sk) = \"([0-9a-f]+)\"",t)])')"
echo "ZPSTATUS[$LABEL] relay script finished"
