# First Real Multi-Node V3 Testnet — Execution Report

**Remote HEAD:** `9f03577` (`fix(runtime): prevent legacy V3 cover traffic downgrade`)
**Nature:** live execution, not read-only. Source code was **not** modified — every workaround below is an operational/config choice (env vars, CLI flags, a `config.toml`, distinct `$HOME` directories) explicitly permitted by the task, or an already-existing, first-class opt-in feature flag (`--features dev-fixtures` / `ZERO_DEV_DIRAUTH=1`) whose own panic message directs operators to it for exactly this scenario.

**Critical rule honored throughout:** every claim below is backed by a specific log line or command output captured during this session. Where something was not observed live, it is stated as not observed, not inferred as working.

---

## 1. Binary hash

| Build | SHA-256 | Size |
|---|---|---|
| `cargo build --release --bin zero` | `92286359982b96be60128968f9a328ba6f85db559fefbdb3744a1f94cb5163db` | 13,183,616 bytes |
| `cargo build --release --bin zero --features dev-fixtures` (used for the actual testnet run — see §16, Blocker 1) | `05a5083137ca38b93e38b5bee2ac3d8ad63b1b9a085cb05eb23794fbb00f5e28` | (not re-measured; same profile) |

Both compiled clean (0 errors), matching this engagement's established `cargo check --bin zero` baseline.

## 2. Node identities / topology

Four independent installations, each under its own `$HOME` (no CLI flag exists for a separate state directory — `dirs_next::home_dir()` is the only source, so distinct `$HOME` env vars were used per process, not a source change):

| Node | Role | Bind | State dir |
|---|---|---|---|
| Guard | guard | `192.0.2.2:19001` | `/tmp/testnet/guard/.zero_protocol/` |
| Mix1 | mix | `192.0.2.2:19002` | `/tmp/testnet/mix1/.zero_protocol/` |
| Mix2 | mix | `192.0.2.2:19003` | `/tmp/testnet/mix2/.zero_protocol/` |
| Exit | exit | `192.0.2.2:19004` | `/tmp/testnet/exit/.zero_protocol/` |

(`127.0.0.1` was rejected by `node_install::validate_bind_addr`/`zero_dns::validate_announce_addr` — "loopback address" — so the sandbox's one real interface address, `192.0.2.2`, was used with 4 distinct ports instead.)

All 4 installed via the repository's native `zero node install --type <role> --bind <addr>`, confirmed independent:

```
guard: signing_pk=af6a4e3d... x25519_pk=84a8ac80... ml_kem_768_pk=251cb8a1... (2368 hex chars)
mix1:  signing_pk=450ab4ad... x25519_pk=3e7619cf... ml_kem_768_pk=69ea4cd7... (2368 hex chars)
mix2:  signing_pk=293685ab... x25519_pk=d71db8b4... ml_kem_768_pk=1a1b0562... (2368 hex chars)
exit:  signing_pk=77b3e022... x25519_pk=9e4a3e06... ml_kem_768_pk=155161ae... (2368 hex chars)
```

Verified pairwise-distinct: all 4 `signing_sk` values collected and passed through `sort -u`, yielding exactly 4 unique lines — **no shared key material**. Each node also received an ML-DSA-65 post-quantum signing keypair (3904 hex chars each, also distinct). ML-KEM-768 relay capability is confirmed present natively at install time for all 4 — no manual step required.

## 3. DHT bootstrap

`--directory=dht` was used per the task's explicit instruction, with **no HTTP DirAuth server invented or patched**.

**First blocker hit and resolved via an existing feature flag** (§16, Blocker 1): the Guard panicked on first launch — `directory.rs:172`, *"DirAuth trust roots required... refuse to trust any consensus (fail closed)... for local test only rebuild with --features dev-fixtures and set ZERO_DEV_DIRAUTH=1"*. This is a pre-existing, first-class, double-gated (compile-time feature + runtime env var) dev/test escape hatch — confirmed in `Cargo.toml` (`dev-fixtures = []`, `required-features = ["dev-fixtures"]`) and `src/dirauth/trust.rs`. Rebuilding with `--features dev-fixtures` and running with `ZERO_DEV_DIRAUTH=1` is not a source modification; it is the exact, intended path the codebase itself names for this situation.

With that resolved, all 4 relay processes started successfully as independent OS processes (`ps aux` confirmed 4 distinct PIDs, distinct listening ports 20001–20004 for the `ZERO_PROXY` TCP listener). Each spawned its own DHT node (`dht::DhtNode::from_socket`) and announced its role via `node_ads::announce_self`:

```
[node_ads] NodeAd published: role=guard addr=192.0.2.2:19001
[node_ads] NodeAd published: role=mix   addr=192.0.2.2:19002
[node_ads] NodeAd published: role=mix   addr=192.0.2.2:19003
[node_ads] NodeAd published: role=exit  addr=192.0.2.2:19004
```

**Real cross-process DHT discovery was then observed on the client side** (§5) — this is the strongest positive live result of this session.

**Relay descriptors available**: yes, at each node's own `descriptor.json` (e.g., `/tmp/testnet/guard/.zero_protocol/descriptor.json`), containing the ML-KEM-768 key.

**Consensus/discovery data available via DHT**: partially — see §5/§16 Blocker 2 for the precise limit found.

## 4. Node startup

| Node | PID | Start (relative) | Listening ports observed |
|---|---|---|---|
| Guard | 16035 | t+0s | 20001 (TCP proxy); TLS 8443 (only Guard succeeded — others hit "Address already in use", a same-host artifact of a fixed, non-per-node TLS port default) |
| Mix1 | 20013 | t+~2min | 20002 |
| Mix2 | 20027 | t+~2min | 20003 |
| Exit | 20041 | t+~2min | 20004 |
| Client daemon | 24759 | t+~4min | IPC socket `/var/run/zero/daemon.sock` |

All 4 relay processes ran continuously and were confirmed still alive via `ps` at every checkpoint until deliberately terminated at the end of this session (`kill`, clean exit, confirmed via a follow-up `ps` showing zero remaining `zero` processes).

## 5. V3 capability discovery — the actual, precise result

The client daemon (`zero daemon --no-local-nodes --directory=dht`, with a `config.toml` setting `require_v3 = true` and `directory_mode = "dht"`) was issued `zero daemon --connect 3`. Full log evidence:

```
[bootstrap] registry yielded only 0 peers (need 3) — hardcoded fallback
[bootstrap] hardcoded fallback: 4 seeds
[dht] bootstrap → 192.0.2.2:19001
[dht] 192.0.2.2:43382 → 89b76b9a (guard)
[dht] bootstrap → 192.0.2.2:19002
[dht] 192.0.2.2:37501 → 0a1410bd (mix)
[dht] bootstrap → 192.0.2.2:19003
[dht] 192.0.2.2:37897 → 2e8eadd2 (mix)
[dht] bootstrap → 192.0.2.2:19004
[dht] 192.0.2.2:34987 → 2db25ffb (exit)
[bootstrap] hardcoded bootstrap: 4 DHT peers
[daemon] DHT mode: discovering nodes via infrastructure domains
[daemon] DHT mode: 1 guards, 2 mixes, 1 exits (1005ms parallel)
[TIMING] +6234ms start_vpn FAILED: require_v3: no eligible V3 path for circuit[0]: insufficient V3-capable relays: 0 eligible guards, 0 eligible relays/mixes, 0 eligible exits
```

**This is real evidence of real cross-process discovery**: the client's DHT layer independently contacted all 4 separate relay processes over the network stack (not in-process), received a real DHT node-ID handshake response from each (`89b76b9a`/`0a1410bd`/`2e8eadd2`/`2db25ffb`), and role-discovery via `node_ads::discover_guards/mixes/exits` correctly recovered the exact topology (1 guard + 2 mixes + 1 exit = 4, matching what was actually deployed).

**Root cause of 0 V3-eligible relays, found by direct source inspection after this result**: `src/node_ads.rs`'s `NodeAd` struct (the record type carried by DHT discovery) has no `ml_kem_768` field at all —

```rust
pub struct NodeAd {
    pub signing_pk: [u8; 32],
    pub x25519_pk: [u8; 32],
    pub address: String,
    pub role: String,
    pub timestamp: u64,
    pub ttl: u32,
    pub signature: [u8; 64],
    pub pq_routing_supported: bool,   // a different, older flag — not ML-KEM-768
}
```

and its `to_remote_node()` conversion hardcodes `ml_kem_768: String::new()` unconditionally (`node_ads.rs:299`). Every relay discovered via this path is therefore structurally incapable of ever satisfying `RemoteNode::is_v3_capable()`, regardless of the relay's real, genuine ML-KEM-768 capability (confirmed present on all 4 test relays, §2) — the DHT advertisement wire format simply never carries that field. This is a precise, source-verified finding, not a guess: the live log's "0 eligible guards, 0 eligible relays/mixes, 0 eligible exits" is exactly what this code would produce given 4 correctly-discovered-but-`ml_kem_768`-empty `RemoteNode` records.

Per this task's explicit instruction, **this was not patched** — `node_ads.rs` was not modified. This is reported as the precise blocker instead (§16, Blocker 2).

**require_v3=true selecting only capable nodes**: confirmed working correctly, in the only sense actually testable here — it correctly identified that 0 of the 4 discovered nodes qualify and **hard-failed the circuit build rather than falling back**, exactly as designed (`select_path_require_v3` returning `Err`, `start_vpn` propagating it as a failure, never a legacy/Sphinx circuit). This is itself a genuine, live confirmation of the no-downgrade guarantee under a real operational failure condition — arguably the most valuable single piece of evidence from this session for that specific property, precisely because it was accidental (the blocker), not staged.

## 6. Real V3 handshake — NOT achieved this session

Because path selection hard-failed before any handshake attempt (§5), **no cross-process V3 handshake was completed or observed**. No `client_handshake_v3` call was made against any of the 4 live relay processes during this session. This is stated plainly per the critical rule: do not claim this proven without live evidence, and none exists from this run.

What **is** already established with genuine live evidence, from this engagement's existing automated test suite (re-confirmed passing, 169/169, immediately prior to this session — not re-run again during this live-execution task): real ML-KEM-768/X25519 handshakes, transcript binding, and 9-key session derivation, exercised over real localhost UDP sockets in `runtime2_transcript_binding_tests.rs`. That is process-internal (both ends of the test run in the same test binary), not the cross-OS-process evidence this task specifically asked for, and this session did not close that gap.

## 7. TCP test — not attempted

Blocked upstream by §5/§6 — no circuit was ever established, so no application traffic could be routed through one. Not attempted.

## 8. UDP test — not attempted

Same reason as §7.

## 9. ICMP / health — not attempted on the live testnet

Same reason as §7. (The V3 health-monitor's use of a real ICMP loop-back cell instead of Sphinx is established by this engagement's existing Runtime-3 test suite, re-confirmed passing pre-session — not independently re-demonstrated on this live multi-process deployment.)

## 10. Mixing — not measured

No V3 relay-hop cell ever flowed through any of the 4 live relay processes' mix queues during this session (no circuit was built), so arrival/queue/release/forward timestamps could not be captured. Not measured.

## 11. Replay attack — not performed

No legitimate backward V3 cell was ever produced this session to capture and reinject. Not performed.

## 12. Failure/recovery — not exercised on the live testnet

Node-kill/restart procedures (Guard, Exit) were not exercised against an active circuit this session, since no circuit was ever active. The clean shutdown at the end of this session (§4) is the only live process-lifecycle event observed, and it was a deliberate, orderly termination, not a failure-injection test.

## 13. Circuit rotation — not exercised

Same reason as §12 — no circuit ever existed to rotate.

## 14. Consensus/discovery change — partially observed

The one discovery-related live behavior actually captured is documented in full in §5 (DHT bootstrap discovering the exact 4-node topology). No consensus *change* (e.g., a 5th node joining mid-session, or a relay's capability changing) was tested.

## 15. Privacy evidence

Grepped all captured live process logs (`/tmp/testnet/*/run.log`, `/tmp/testnet/*/daemon_run*.log`) for the established forbidden-field patterns (`from=\{`, `peer=\{`, `dest=\{`, `dst=\{`, `cid=\{`, `circuit_id=\{`): **zero matches**. The only IP:port values appearing in the captured logs are each node's own bind address and the hardcoded DHT bootstrap-seed address list (§16) — not a client or destination address in the CLAUDE.md-forbidden sense.

## 16. Resource measurements

`ps -o pid,rss,vsz,etime` sampled at the end of the session, after 1–5 minutes of continuous runtime per process:

| Process | RSS | Elapsed |
|---|---|---|
| Guard (16035) | 11.5 MB | 5m26s |
| Mix1 (20013) | 11.6 MB | 3m17s |
| Mix2 (20027) | 11.5 MB | 3m17s |
| Exit (20041) | 11.2 MB | 3m17s |
| Client daemon (24759) | 12.0 MB | 1m04s |

No unbounded growth observed over these (short) intervals — consistent with, but not a substitute for, the longer-run measurement the prior readiness audit recommended. No V3 sessions, mix-queue entries, or TCP/UDP flow-table entries were ever created (no circuit was built), so those specific structures could not be measured under load this session.

## 17. Exact failures encountered (chronological)

1. `zero node install --bind 127.0.0.1:...` → rejected, "loopback address" (`node_install::validate_bind_addr`). **Resolved**: used the sandbox's real interface `192.0.2.2` with distinct ports instead.
2. `zero --directory=dht node ...` (flag placed before the subcommand) → printed the help banner instead of running. **Resolved**: `--directory=dht` must appear after the subcommand and its positional args, since `main.rs` matches the subcommand strictly at `args[1]`.
3. Guard startup panic: `directory.rs:172`, DirAuth trust roots missing, fail-closed. **Resolved**: rebuilt with `--features dev-fixtures`, ran with `ZERO_DEV_DIRAUTH=1` (§16 Blocker 1 in the readiness-audit sense — see below).
4. `--dir 192.0.2.2:19001` (bare address, no scheme) → `"directory URL must use https:// or http:// — got: ..."` (`url_validation::validate_directory_url`). **Resolved**: abandoned `--dir` as a peer-hint mechanism; it is strictly an HTTP-directory-mode URL, not a DHT bootstrap hint.
5. `zero client 3` → used a *different*, older, non-`require_v3`-aware legacy demo path (`src/client.rs`), attempted a classical handshake against hardcoded `127.0.0.1:9001-9004`, timed out (those addresses were never populated). **Resolved by realization**: this is not the code path this engagement's V3 work lives in; switched to `zero daemon` / `zero daemon --connect`, which invokes `daemon::start_vpn` — the actual `require_v3`-aware implementation.
6. `zero vpn 3` → also a separate, simpler `src/vpn.rs::run_vpn` implementation that does not consult `ZeroConfig`/`require_v3` at all, and internally spins up its own throwaway local demo relays. Not useful for this task; abandoned in favor of `zero daemon`.
7. `zero daemon --no-local-nodes ...` re-saved `config.toml` back to disk on startup, silently resetting `require_v3` to `false` (the file's own written-out default) even though it had just been set `true`. **Resolved**: re-edited `require_v3 = true` after the daemon's own save, then restarted the daemon fresh so it loaded the corrected value at startup before issuing `--connect`.
8. `zero daemon --connect 3` → real DHT discovery of all 4 live relay processes succeeded, but `start_vpn` hard-failed: `require_v3: no eligible V3 path for circuit[0]: insufficient V3-capable relays: 0/0/0`. **Root cause found, not resolved** (correctly out of scope to patch): `NodeAd` (`src/node_ads.rs`) has no field to carry ML-KEM-768 capability data through DHT discovery — see §16 Blocker 2.

## 18. Exact source/runtime blockers

**Blocker 1 — DirAuth trust roots required by default; resolved via an existing dev-fixtures flag, not a source change.**
- Source: `src/directory.rs:172`, `src/dirauth/trust.rs`.
- Why it blocks: a fresh local testnet has no DirAuth trust-root chain to install, and none is provided by this repository for local use.
- Resolution used: `--features dev-fixtures` + `ZERO_DEV_DIRAUTH=1` — a pre-existing, intended, double-gated escape hatch. Not a blocker for future testnet attempts once this is known.
- Severity: Low (documented, one build flag away).

**Blocker 2 — DHT-discovered relays are structurally never V3-capable, because `NodeAd` carries no ML-KEM-768 field.**
- Source: `src/node_ads.rs:45-55` (`NodeAd` struct definition), `:288-308` (`to_remote_node()`, hardcodes `ml_kem_768: String::new()`).
- Why it blocks: this is the exact mechanism the prior readiness audit told this task to use instead of an HTTP DirAuth server (`--directory=dht`). It works for peer discovery and role classification (proven live, §5) but cannot carry the one capability field `require_v3=true` path selection requires, so **every DHT-discovered node is permanently ineligible**, regardless of the relay's real capability.
- Severity: **High for `require_v3=true` + `--directory=dht` specifically** — this combination, which is exactly what the prior audit recommended as the workable path, cannot complete a circuit as currently implemented. It does not affect `require_v3=false` operation (untested this session, out of this task's scope) or the read-only-audited HTTP DirAuth mode (which has its own, separate blocker — no server implementation — from the prior audit).
- Required action: add an `ml_kem_768` field to `NodeAd`, sign it as part of the existing `NodeAd::create`/`verify` signature coverage, and populate it in `to_remote_node()`. This is a real, scoped code change — correctly **not** made during this session, per the task's explicit instruction to stop and report rather than silently alter architecture.

No other source-level blocker was found. Every other failure in §17 was resolved by an operational/config choice, not a code gap.

---

## FINAL VERDICT

**TESTNET BLOCKED**

Four independent, real relay processes were built, installed with distinct verified identities (including genuine ML-KEM-768 keys), and run continuously and stably for several minutes with zero privacy-log violations and no observed resource growth. Real cross-process DHT peer discovery was demonstrated live — a genuine result, not a unit test — correctly recovering the exact 4-node topology. `require_v3=true`'s fail-closed guarantee was itself confirmed live: when 0 relays proved V3-eligible, the daemon refused to build any circuit rather than downgrading, exactly as designed. The precise, source-verified reason no relay was found V3-eligible is a real, previously-undiscovered gap: `src/node_ads.rs`'s `NodeAd` DHT-advertisement record has no field for ML-KEM-768 capability. This blocks Steps 6 through 15 of the task (real handshake, TCP, UDP, health, mixing, replay, failure/recovery, rotation, consensus change) from being executed with genuine multi-process evidence in this session. Per the task's explicit instruction, this was not patched; it is reported here as the concrete, exact blocker standing between the current repository and a completed first V3 testnet run using the DHT bootstrap path.
