#!/usr/bin/env python3
"""
v3_inventory.py — generate the Zero Protocol v3 migration inventory from source.

Usage:
    python3 scripts/v3_inventory.py --src src/ --out docs/migration/INVENTORY.md
    python3 scripts/v3_inventory.py --src src/ --out docs/migration/inventory.json --format json

Regenerate this file. Never hand-edit it. Hand-edited inventories drift from
source within one sprint; that drift is the failure this script exists to prevent.

Only the DISPOSITION table below is maintained by hand. Everything else is
derived from the repository.
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# Hand-maintained: module -> (disposition, phase, note)
# Dispositions: KEEP | EXTEND | REFACTOR | REWRITE | DELETE | NEW
# Derived from ZERO_PROTOCOL_V3_ARCHITECTURE.md and ZERO_PROTOCOL_V3_ROADMAP.md
# ---------------------------------------------------------------------------
DISPOSITION = {
    # --- Phase 1: cell + crypto core -------------------------------------
    "packet.rs":            ("REFACTOR", 1, "1320 B cell, new transport/routing headers, universal fragmentation, new packet types"),
    "sphinx.rs":            ("REFACTOR", 1, "Retain header processing for EXTEND; drop 1600 B cell; per-hop keys move to HKDF"),
    "pq_sphinx.rs":         ("REWRITE",  1, "DELETE per-packet KEM (4352 B ct/packet). KEM only at circuit build, ntor-style implicit auth"),
    "pq_kdf.rs":            ("REFACTOR", 1, "HKDF-SHA-512 with INFO(label,hop,epoch,TH); remove BLAKE2b-as-KDF"),
    "crypto.rs":            ("EXTEND",   1, "Add ML-DSA-65 keygen/sign/verify alongside Ed25519"),
    "replay.rs":            ("REWRITE",  1, "HashSet 65536 (~4 MB/window) -> 8192-bit bitmap (~1 KB/direction/circuit)"),
    "transcript.rs":        ("NEW",      1, "Byte-exact TH construction, length-prefixed, relay keys from consensus only"),
    "kdf.rs":               ("NEW",      1, "Key schedule, all labels from architecture 7.5"),
    "onion_fwd.rs":         ("NEW",      1, "Adiantum forward layers + tweak + redundancy header"),
    "onion_bwd.rs":         ("NEW",      1, "ChaCha20 backward layers + exit XChaCha20-Poly1305, normative nonces"),

    # --- Phase 2: directory / consensus -----------------------------------
    "directory.rs":         ("REWRITE",  2, "k-of-n consensus verification, hash chain, params at runtime"),
    "node_ads.rs":          ("REWRITE",  2, "NodeAd v2 -> descriptor schema with dual signatures + exit_policy + stake"),
    "gossip.rs":            ("EXTEND",   2, "Advertise (period, consensus_hash); fail closed on mismatch"),
    "bootstrap.rs":         ("EXTEND",   2, "Consensus-aware; in-network CONSENSUS_REQ/RESP fallback"),
    "bootstrap_registry.rs":("EXTEND",   2, "DirAuth endpoints replace seed node list"),
    "cert.rs":              ("REWRITE",  2, "Subsumed by descriptor + consensus; ZeroCert format retired"),
    "csr.rs":               ("DELETE",   2, "Dead code; superseded by descriptor publication"),
    "dirauth/vote.rs":      ("NEW",      2, "Per-authority vote generation"),
    "dirauth/consensus.rs": ("NEW",      2, "Deterministic consensus computation; byte-identical across authorities"),
    "dirauth/log.rs":       ("NEW",      2, "Append-only transparency log"),
    "dirauth/sr.rs":        ("NEW",      2, "Shared randomness commit-reveal"),
    "dirauth/measure.rs":   ("NEW",      2, "Bandwidth probes indistinguishable from user traffic"),

    # --- Phase 3: path selection ------------------------------------------
    "guard.rs":             ("EXTEND",   3, "2 primary / 4 total, 60-day lifetime, mutual diversity in guard set"),
    "reputation.rs":        ("KEEP",     3, "Sound as-is; wire scores into consensus weighting"),

    # --- Phase 4: transports ----------------------------------------------
    "transport.rs":         ("REFACTOR", 4, "Formal ZeroTransport trait; hop-1 scope enforced; OBFS hardening"),
    "tls_transport.rs":     ("EXTEND",   4, "Constant-size record packing so cell count is not observable"),
    "quic_transport.rs":    ("NEW",      4, "QUIC datagram transport on 443"),
    "bridge.rs":            ("NEW",      4, "DirAuth-signed bridge records, offline-verifiable"),
    "nat.rs":               ("KEEP",     4, "STUN/keepalive unchanged"),

    # --- Phase 5: privacy profiles ----------------------------------------
    "privacy.rs":           ("REWRITE",  5, "L1/L2/L3 + hop presets; remove per-circuit cover; mix delay default 0"),
    "shaper.rs":            ("NEW",      5, "Link-level constant-rate scheduler + rate ladder + 60 s change floor"),
    "loop_traffic.rs":      ("NEW",      5, "LOOP cell generation, exit turnaround, client verification, loss alerting"),

    # --- Phase 6: credentials ---------------------------------------------
    "admission.rs":         ("DELETE",   6, "Static shared tokens replaced by unlinkable blind-RSA credentials"),
    "credential.rs":        ("NEW",      6, "Token store, batch fetch, epoch rotation, spend"),

    # --- Phase 7: MTU / exit / hidden services ----------------------------
    "tun_stack.rs":         ("EXTEND",   7, "Inner MTU 1220, MSS clamp, inner-segment reassembly"),
    "forwarder.rs":         ("EXTEND",   7, "Exit-side PMTUD + per-destination cache + inner segmentation + policy enforcement"),
    "hidden_service.rs":    ("EXTEND",   7, "ML-DSA-65 signatures, shared-random blinding"),
    "zero_dns.rs":          ("EXTEND",   7, "Dual signatures, record renewal, consensus-listed DHT IDs"),
    "intro_point.rs":       ("EXTEND",   7, "Client proof-of-work under congestion"),
    "hs_circuit.rs":        ("EXTEND",   7, "Rebuild on v3 circuit primitives"),
    "hs_client.rs":         ("EXTEND",   7, "Descriptor verification with dual signatures"),
    "hs_listener.rs":       ("KEEP",     7, ""),
    "hs_vanguard.rs":       ("KEEP",     7, "L2=4 / L3=8 layout is correct"),
    "intro_circuit.rs":     ("EXTEND",   7, "Rebuild on v3 circuit primitives"),
    "rendezvous.rs":        ("EXTEND",   7, "Rebuild on v3 circuit primitives"),
    "rendezvous_circuit.rs":("EXTEND",   7, "Rebuild on v3 circuit primitives"),
    "dht.rs":               ("EXTEND",   7, "NodeId from ML-DSA pk; require consensus listing"),
    "dns.rs":               ("KEEP",     7, "DoH proxy; verify kill switch covers it"),

    # --- Phase 8: economics -----------------------------------------------
    "accounting.rs":        ("EXTEND",   8, "RECEIPT cells, min(self, countersigned), sampling, ^0.8 curve, guards on capacity"),
    "settlement.rs":        ("NEW",      8, "Epoch settlement and payout computation"),
    "node_ops.rs":          ("REFACTOR", 8, "Restrict metrics to the frozen health+transfer schema"),

    # --- Cross-cutting ------------------------------------------------------
    "daemon.rs":            ("REFACTOR", 1, "Touched in nearly every phase; split before it grows past 2.5k LoC"),
    "config.rs":            ("REFACTOR", 2, "Remove hardcoded seed nodes/keys; params come from consensus"),
    "main.rs":              ("EXTEND",   9, "CLI surface for new subsystems"),
    "socks5.rs":            ("KEEP",     7, ""),
    "ipc.rs":               ("KEEP",     9, ""),
    "key_protect.rs":       ("EXTEND",   2, "Wrap ML-DSA private keys (4032 B) alongside Ed25519"),
    "node_install.rs":      ("EXTEND",   2, "Generate 4 keypairs; stake proof; descriptor publication"),
    "client.rs":            ("REFACTOR", 1, "Test client against new cell format"),
    "release_manager.rs":   ("KEEP",     9, ""),
    "release_signing.rs":   ("EXTEND",   9, "Dual-signature release manifests"),
    "alpha_validation.rs":  ("EXTEND",   9, "Add v3 exit-criteria probes"),
    "deep_tests.rs":        ("REFACTOR", 0, "Move inline integration tests out of src/ into tests/"),
}

# ---------------------------------------------------------------------------
# Automatic markers: regex -> short flag shown in the table
# These surface facts about the code that contradict the v3 design.
# ---------------------------------------------------------------------------
MARKERS = [
    (r"\b1600\b|SPHINX_LEN",                    "CELL-1600",  "Old 1600 B cell; exceeds 1500 B path MTU with UDP+IP"),
    (r"\b1024\b\s*;?\s*//.*payload|PAYLOAD_LEN", "PAYLOAD-1024", "Old payload constant"),
    (r"HashSet\s*<\s*\[\s*u8\s*;\s*24\s*\]",    "REPLAY-SET", "Replay HashSet; replace with bitmap"),
    (r"PQ_CT_ARRAY_LEN|pq_cts|4352|4929",       "PERPKT-KEM", "Per-packet ML-KEM ciphertexts in the data path"),
    (r"blake2|Blake2b",                         "BLAKE2",     "Check: hashing (ok) vs key expansion (must be HKDF)"),
    (r"ed25519",                                "ED25519",    "Needs a paired ML-DSA-65 key"),
    (r"ml[_-]?kem|MLKEM",                       "MLKEM",      "PQ KEM present"),
    (r"ml[_-]?dsa|MLDSA",                       "MLDSA",      "PQ signature present"),
    (r"\b(89\.167\.|204\.168\.)\d+\.\d+",       "HARDCODED-IP", "Hardcoded seed node; must come from consensus"),
    (r"DEFAULT_(GUARD|MIX1|MIX2|EXIT)_PK",      "HARDCODED-PK", "Hardcoded node key; must come from consensus"),
    (r"L1|L2|L3|L4|PrivacyLevel",               "PRIVACY-LVL", "Privacy level logic; profiles change in Phase 5"),
    (r"client_ip|peer_addr.*log|src_ip.*log",   "IP-LOG?",    "AUDIT: possible client IP in logs/metrics"),
    (r"unsafe\s*\{",                            "UNSAFE",     "Unsafe block; needs review"),
    (r"\.unwrap\(\)|\.expect\(",                "PANIC-RISK", "Panic path; forbidden on packet hot paths"),
]

RISK_FLAGS = {"CELL-1600", "PERPKT-KEM", "REPLAY-SET", "HARDCODED-IP", "HARDCODED-PK", "IP-LOG?"}
ORDER = {"NEW": 0, "REWRITE": 1, "REFACTOR": 2, "EXTEND": 3, "KEEP": 4, "DELETE": 5, "UNTRIAGED": 6}


def scan_file(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return None
    loc = sum(1 for line in text.splitlines() if line.strip() and not line.strip().startswith("//"))
    flags, panics = [], 0
    for pattern, flag, _ in MARKERS:
        hits = re.findall(pattern, text, re.IGNORECASE)
        if hits:
            if flag == "PANIC-RISK":
                panics = len(hits)
            flags.append(flag)
    has_tests = "#[cfg(test)]" in text or "#[test]" in text
    return {"loc": loc, "flags": flags, "panics": panics, "has_tests": has_tests}


def collect(src_root):
    rows = []
    for dirpath, _dirs, files in os.walk(src_root):
        for name in sorted(files):
            if not name.endswith(".rs"):
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, src_root)
            info = scan_file(full)
            if info is None:
                continue
            disp, phase, note = DISPOSITION.get(name, DISPOSITION.get(rel, ("UNTRIAGED", 99, "Not in migration map — triage required")))
            rows.append({
                "file": rel, "loc": info["loc"], "disposition": disp, "phase": phase,
                "flags": info["flags"], "panics": info["panics"],
                "has_tests": info["has_tests"], "note": note,
                "risk": bool(RISK_FLAGS.intersection(info["flags"])),
            })
    return rows


def planned_new(existing):
    have = {r["file"] for r in existing} | {os.path.basename(r["file"]) for r in existing}
    out = []
    for name, (disp, phase, note) in DISPOSITION.items():
        if disp == "NEW" and name not in have:
            out.append({"file": name, "loc": 0, "disposition": "NEW", "phase": phase,
                        "flags": [], "panics": 0, "has_tests": False, "note": note, "risk": False})
    return out


def render_markdown(rows):
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    total_loc = sum(r["loc"] for r in rows)
    counts = {}
    for r in rows:
        counts[r["disposition"]] = counts.get(r["disposition"], 0) + 1

    out = []
    out.append("# Zero Protocol v3 — Migration Inventory\n")
    out.append(f"**Generated:** {stamp} — *do not hand-edit; regenerate with `scripts/v3_inventory.py`*\n")
    out.append(f"**Files:** {len(rows)} · **Existing LoC:** {total_loc:,}\n")

    out.append("\n## Disposition summary\n")
    out.append("| Disposition | Files | LoC affected |")
    out.append("|---|---:|---:|")
    for disp in sorted(counts, key=lambda d: ORDER.get(d, 9)):
        loc = sum(r["loc"] for r in rows if r["disposition"] == disp)
        out.append(f"| {disp} | {counts[disp]} | {loc:,} |")

    risky = [r for r in rows if r["risk"]]
    if risky:
        out.append("\n## Blocking defects — fix before or during Phase 1\n")
        out.append("| File | Flags | Why it blocks |")
        out.append("|---|---|---|")
        reasons = {f: why for _p, f, why in MARKERS}
        for r in sorted(risky, key=lambda x: x["file"]):
            fl = [f for f in r["flags"] if f in RISK_FLAGS]
            out.append(f"| `{r['file']}` | {', '.join(fl)} | {reasons.get(fl[0], '')} |")

    untriaged = [r for r in rows if r["disposition"] == "UNTRIAGED"]
    if untriaged:
        out.append("\n## Untriaged — add to DISPOSITION in the script\n")
        for r in sorted(untriaged, key=lambda x: -x["loc"]):
            out.append(f"- `{r['file']}` ({r['loc']:,} LoC)")

    out.append("\n## Full inventory\n")
    out.append("| Phase | File | LoC | Disposition | Tests | Panics | Flags | Change required |")
    out.append("|---:|---|---:|---|:-:|---:|---|---|")
    for r in sorted(rows, key=lambda x: (x["phase"], ORDER.get(x["disposition"], 9), x["file"])):
        tests = "yes" if r["has_tests"] else "—"
        flags = ", ".join(f for f in r["flags"] if f != "PANIC-RISK") or "—"
        loc = f"{r['loc']:,}" if r["loc"] else "new"
        out.append(f"| {r['phase'] if r['phase'] != 99 else '?'} | `{r['file']}` | {loc} | {r['disposition']} | "
                   f"{tests} | {r['panics'] or '—'} | {flags} | {r['note']} |")

    out.append("\n---\n")
    out.append("**Panics column** counts `.unwrap()` / `.expect(` occurrences. These are forbidden on packet "
               "hot paths — a panic in a relay's forwarding loop is a remote denial of service.\n")
    out.append("**IP-LOG?** is a heuristic, not a finding. Every hit needs a human read against "
               "architecture section 15.2 (prohibited metrics).\n")
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="src", help="path to Rust source root")
    ap.add_argument("--out", default="-", help="output path, or - for stdout")
    ap.add_argument("--format", choices=["md", "json"], default="md")
    args = ap.parse_args()

    if not os.path.isdir(args.src):
        sys.exit(f"error: source directory not found: {args.src}")

    rows = collect(args.src)
    rows += planned_new(rows)

    text = json.dumps(rows, indent=2) if args.format == "json" else render_markdown(rows)

    if args.out == "-":
        sys.stdout.write(text)
    else:
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"wrote {args.out} ({len(rows)} files)")


if __name__ == "__main__":
    main()
