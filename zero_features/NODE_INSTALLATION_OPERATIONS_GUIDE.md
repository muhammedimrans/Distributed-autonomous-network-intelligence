# Node Installation and Operations Guide (Linux + Windows)

This is an operator runbook: how to take a compiled `zero` binary and stand up a **Guard**, **Mix**, or **Exit** relay, and (for development/testing only) an **Admin DA** / **Trust Anchor** authority pair, on Linux or Windows. It complements `02-node-installation-and-identity.md` (the architecture/security-rationale writeup of the same install step) and `13-authoritative-nodes-and-pg5.md` (the authority pipeline's internals) — this document is the "what do I actually type" companion to both, cross-checked directly against `src/main.rs` and `src/node_install.rs` on the current branch.

**Status disclaimer, matching the rest of this documentation set**: Zero Protocol is pre-alpha (`README.md`). Guard/Mix/Exit relay installation below is the real, production-implemented path. The Admin DA/Trust Anchor sections are explicitly **DEV/TEST only** — every relevant source module says so in its own doc comment, and there is no production directory-authority deployment path in this codebase at all (`AUTHORITY_AND_CONSENSUS.md`). If you're running real relays today, they need `--dir` pointed at a consensus source you control (a PG-5 dev/test harness, per §5 below) — there is no public production directory service to point at.

**A note on `install.sh` / `install.ps1` at the repository root**: these two scripts describe a different, non-matching binary (`zero-node`), a `--config`/`--role` flag set the real `zero` binary does not have, and a config schema (`[identity]`/`[consensus]`/`[transport]` TOML sections) that isn't `NodeConfig` in `node_install.rs`. They also point at a placeholder GitHub org (`your-org/zero-protocol-releases`) that doesn't exist. They appear to be aspirational scaffolding for a future packaged-release flow, not documentation of the binary you have today. **Do not follow their syntax.** Everything below is checked against the CLI that actually compiles and runs.

---

## 1. Prerequisites

### Both platforms

- A compiled `zero` binary (`Cargo.toml`'s `[[bin]] name = "zero"`) for the target OS/architecture — either one you already built, or built from source (§2).
- An open **inbound UDP** port for the relay's `--bind` address — the wire transport is fundamentally UDP-based (`17-nat-stun-and-mtu-handling.md`). No inbound TCP is required on the relay port itself.
- Outbound network access (UDP to peers; HTTP(S) to whatever `--dir` URL serves your consensus document).

### Linux only

- `systemd` if you want `zero node install` to register and manage the relay as a service (it does this automatically — see §3). Without systemd, the binary still runs fine standalone; you just run/supervise it yourself.
- A `zero` system user, **if** you intend to use the generated systemd unit as-is (it hardcodes `User=zero`). `zero node install` does **not** create this user for you — create it yourself first:
  ```bash
  sudo useradd --system --no-create-home --shell /usr/sbin/nologin zero
  ```
  (Or edit the generated unit's `User=` line to match whatever account you actually want to run as, before enabling it.)
- Optionally, `ZERO_KEY_PASSPHRASE` set in the environment **before** running `zero node install` — see §4's key-protection callout below. This is the single most important prerequisite to get right before generating identity keys.

### Windows only

- **`wintun.dll`** in the same directory as `zero.exe`. The binary loads it explicitly (`wintun::load_from_path("wintun.dll")`) and will fail with `"Failed to load wintun.dll: ... Download from https://wintun.net and place next to zero.exe"` if it's missing. The repository ships a copy at its root (`wintun.dll`) — if you built or downloaded `zero.exe` from this repo, copy that file alongside it. Minimum supported driver version is 0.14; an older `wintun.dll` prints a non-fatal upgrade warning rather than failing outright.
- PowerShell running **as Administrator** for anything that touches the Windows Firewall or writes to `%USERPROFILE%`/system directories in a way that needs elevated rights.
- No native Windows Service wrapper ships with this codebase (see §3.3) — plan for Task Scheduler, NSSM, WinSW, or another external supervisor if you want the relay to survive reboots/crashes unattended, since Windows doesn't get the automatic `Restart=on-failure` behavior Linux gets from systemd.
- DPAPI (built into Windows) handles identity key-at-rest protection automatically — unlike Linux, there's no passphrase environment variable to set.

---

## 2. Getting the binary

### Build from source (both platforms)

```bash
git clone <this-repository-url>
cd Distributed-autonomous-network-intelligence
cargo build --release
# Linux: target/release/zero
# Windows: target\release\zero.exe
```

Default `cargo build` (no `--features`) produces a **production-safe binary**: neither `dev-fixtures` nor `payments_bprime` is a default feature (`Cargo.toml`). Do not add `--features dev-fixtures` for a real relay build — that feature gates the Admin DA/Trust Anchor dev-only tooling described in §5, and its own error message states plainly that it is "development/testnet only — never available in a production build."

### Verifying a distributed binary

If you're handed a `zero`/`zero.exe` binary rather than building it yourself, this repository has a real release-signing pipeline you can use to check it, provided the party who built it published a signed manifest:

```bash
zero release configure --url <release-server-url> --pubkey <maintainer's-ed25519-pubkey-hex>
zero release verify        # checks ./release.json + ./release.sig in the current directory
zero release status        # shows the currently configured channel/URL/pubkey
```

`release.json`/`release.sig` are a `ReleaseManifest` (version, timestamp, signer public key, per-file SHA-256) plus a detached Ed25519 signature over a canonical byte encoding — see `28-release-signing-and-upgrades.md` for the full format. There's no public, well-known release server baked into this codebase (`DEFAULT_RELEASE_BASE_URL` is a placeholder constant, not something wired up by default) — you need the manifest/signature files and a trusted public key from whoever built the binary you're installing.

---

## 3. Installing a relay node (Guard, Mix, or Exit)

The install step is identical across all three roles — only the `--type` value changes.

### 3.1 Run the install command

```bash
# Linux
./zero node install --type guard --bind 0.0.0.0:9001
./zero node install --type mix   --bind 0.0.0.0:9002
./zero node install --type exit  --bind 0.0.0.0:9004

# Windows (PowerShell, as Administrator)
.\zero.exe node install --type guard --bind 0.0.0.0:9001
```

- `--type` accepts exactly `guard`, `mix`, or `exit`; anything else is rejected with an explicit error (`node_install::NodeRole::from_str`).
- `--type` defaults to `guard` and `--bind` defaults to `0.0.0.0:9001` if omitted — always pass both explicitly for a real install.
- Port numbers are not enforced by the code (any `--bind` address/port works); `9001`/`9002`/`9003`/`9004` for guard/mix1/mix2/exit is this project's own existing convention, not a requirement.

This is a one-time, offline step (no network calls except a best-effort descriptor write) that:

1. Generates **four keypairs** — Ed25519 + ML-DSA-65 (signing), X25519 + ML-KEM-768 (key exchange) — this relay's permanent identity.
2. Writes `~/.zero_protocol/node.toml` (Linux: `$HOME/.zero_protocol/node.toml`; Windows: `%USERPROFILE%\.zero_protocol\node.toml` — same code path, `dirs_next::home_dir()`, on both platforms).
3. **Linux only**: generates and writes a `zero-<role>.service` systemd unit to `/etc/systemd/system/`, plus `zero-backup.timer`, `zero-doctor.timer`, and `zero-metrics.timer` units, and runs `systemctl daemon-reload` + `systemctl enable` on all of them (best-effort — a failure here doesn't fail the whole install). On Windows, this step instead writes a unit-file-shaped text file into the config directory as a record, not a real service registration — see §3.3.
4. Best-effort builds and writes a self-signed relay descriptor to `~/.zero_protocol/descriptor.json`. A failure here is logged but does not fail the install.

### 3.2 The critical step you must not skip: key-at-rest protection (Linux)

**Before** running `zero node install` on Linux, set:

```bash
export ZERO_KEY_PASSPHRASE="a strong, unique passphrase"
```

If this is unset, `zero node install` **silently falls back to writing your relay's private keys in plaintext** inside `node.toml`, printing only a warning (`"WARNING: no key protection available (set ZERO_KEY_PASSPHRASE); writing node.toml secrets in plaintext"`) — it does not stop or fail the install. With the passphrase set, keys are protected with Argon2id + XChaCha20-Poly1305 before being written. There's no file-permission hardening applied to `node.toml` by the install code itself either, so if you skip the passphrase, at minimum restrict the file yourself:

```bash
chmod 600 ~/.zero_protocol/node.toml
```

On **Windows**, this whole concern doesn't apply the same way: identity keys are automatically protected with DPAPI (tied to the Windows user account that ran the install), no passphrase needed.

### 3.3 Linux: enabling and starting the service

`zero node install` already ran `systemctl enable` for you. Start it:

```bash
sudo systemctl start zero-guard.service     # or zero-mix.service / zero-exit.service
sudo systemctl status zero-guard.service
journalctl -u zero-guard.service -f
```

The generated unit runs `<path-to-binary> node <bind-addr> --type <role>` as `User=zero` (create this user first — see §1), with `Restart=on-failure`, `RestartSec=5s`, `MemoryMax=512M`, `LimitNOFILE=65536`, and an optional environment file at `/etc/zero_protocol/env` (referenced with the systemd `EnvironmentFile=-` "ignore if missing" prefix, so it's fine if you never create it). If you need to pass `--dir <consensus-url>` or a `--monitor-port`, edit the unit's `ExecStart=` line directly (`sudo systemctl edit --full zero-guard.service`) and reload/restart.

### 3.4 Windows: running the relay persistently

There is no Windows service installer in this codebase — `zero node install` on Windows writes `node.toml` and a text record of what a unit *would* look like, but registers nothing with the Service Control Manager. To run a relay persistently on Windows, pick one:

- **Task Scheduler**: create a task that runs `zero.exe node <bind-addr> --type <role>` at system startup, with "restart on failure" configured in the task's settings (this replaces systemd's `Restart=on-failure`).
- **NSSM** or **WinSW**: wrap `zero.exe node <bind-addr> --type <role>` as a real Windows service, giving you `net start`/`net stop` and automatic restart — these are standard third-party service-wrapper tools, not part of this repository.

Either way, also open the relay's UDP bind port in Windows Firewall:

```powershell
New-NetFirewallRule -DisplayName "Zero Protocol Relay" -Direction Inbound -LocalPort 9001 -Protocol UDP -Action Allow
```

(`zero node install` does not do this for you on either platform — Linux operators need the equivalent `ufw`/`firewalld`/`iptables` rule for their distribution.)

### 3.5 Manually running the process (either platform, foreground/testing)

Once installed, you can always run the relay directly instead of through a service manager — useful for testing or on Windows without a service wrapper set up yet:

```
zero node <bind-addr> [privacy-level] [--type <role>] [--dir <consensus-url>] [--monitor-port <port>]
```

- `<bind-addr>` — same address you passed to `install --bind`.
- `[privacy-level]` — positional, defaults to `2` if omitted (this is the relay's own default privacy-level parameter, distinct from a client's chosen circuit level).
- `--type` — re-asserts the role; if omitted, the process falls back to a different startup path that does not take an explicit type.
- `--dir <url>` — overrides which consensus/directory source to fetch from; defaults to `http://127.0.0.1:8080`, which is only meaningful if you're running a local dev-consensus/PG-5 harness on that port (see §5). This is **not** the same value as `node.toml`'s own `dir_url` field written at install time — `--dir` at process-start time is what's actually used.
- `--monitor-port <port>` — starts an in-process metrics endpoint on that port (separate from `zero metrics serve`'s default port 9091 and `zero monitor`'s default port 9090).

Verify the installed identity offline at any time, with no network calls, via:

```bash
zero node register
```

This parses `node.toml` and checks basic admission configuration, printing `Registration check: OK — ...` or failing with a non-zero exit code and a reason.

---

## 4. What gets created, at a glance

| Item | Linux path | Windows path |
|---|---|---|
| Identity + config | `~/.zero_protocol/node.toml` | `%USERPROFILE%\.zero_protocol\node.toml` |
| Self-signed descriptor | `~/.zero_protocol/descriptor.json` | `%USERPROFILE%\.zero_protocol\descriptor.json` |
| Service unit | `/etc/systemd/system/zero-<role>.service` (real) | config dir (text record only, not a real service — see §3.4) |
| Timers (backup/doctor/metrics) | `/etc/systemd/system/zero-{backup,doctor,metrics}.timer` | not created |
| Exit policy (Exit role only) | `~/.zero_protocol/exit_policy.toml` | same, under `%USERPROFILE%` |

All four identity keypairs (Ed25519, ML-DSA-65, X25519, ML-KEM-768) live hex-encoded inside `node.toml`, protected per §3.2. See `02-node-installation-and-identity.md` for why exactly these four keys and no others, and `03-post-quantum-cryptography.md` for how each is used in the handshake.

---

## 5. Authority nodes: Admin DA and Trust Anchor (DEV/TEST ONLY)

**Read this before doing anything in this section**: there is no production directory-authority path in this codebase. Admin DA and Trust Anchor are collectively this project's dev/test consensus-production harness ("PG-5" — see `13-authoritative-nodes-and-pg5.md` for the full pipeline and `AUTHORITY_AND_CONSENSUS.md` for the governance-gap discussion). Every relevant source file states "NOT production PG-5" in its own doc comment. Production authority headcount, key custody, and rate-limit policy are unresolved governance questions, not something this codebase implements. If your Guard/Mix/Exit relays need a `--dir` consensus source to point at today, this dev/test harness — run by you, on infrastructure you control — is the real mechanism available; there is nothing else to point at.

Both roles require building with `--features dev-fixtures`. Without it, every command below exits immediately with: `"<cmd> requires a build with --features dev-fixtures (development/testnet only — never available in a production build)"`.

```bash
cargo build --release --features dev-fixtures
```

### 5.1 Generate authority keys

```bash
zero admin-da keygen --out admin.key.toml --key-id admin-da-01
zero trust-anchor keygen --out ta1.key.toml --key-id trust-anchor-01
```

### 5.2 Write config files

Both roles are configured entirely by a TOML file passed via `--config` — there's no equivalent set of CLI flags for the config fields themselves. The real field names (`src/dirauth/dev_pg5_process.rs`):

- `AdminDaConfig`: `authority_id`, `key_path`, `admin_roster` (list of `{key_id, ml_dsa65_pk_hex, ed25519_pk_hex, revoked}`), `admin_k` (threshold, `⌊n/2⌋+1`), `submission_bind`, `vote_export_bind`, `measurement_export_bind`, `probe_fingerprints` (optional).
- `TrustAnchorConfig`: `authority_id`, `signer_key_paths`, `admin_roster`, `admin_k`, `trust_roster`, `trust_k`, `admin_vote_endpoints`, `admin_measurement_endpoints` (optional), plus fields for the partial-sign/merge flow below.

There's no shipped example `.toml` template in the repo (`examples/` only holds an unrelated crypto-vector generator) — the real-process integration tests under `tests/pg5_*.rs` are the authoritative reference for constructing one; they serialize these same structs to TOML the same way an operator's hand-written file would be parsed.

### 5.3 Bring the authority pipeline up

```bash
# Admin DA: intake + vote production, long-running
zero admin-da start --config admin.toml

# Trust Anchor: single-signer flow (small deployments)
zero trust-anchor run-once --config ta1.toml     # one period, prints result, exits
zero trust-anchor start --config ta1.toml [--interval-secs N]   # long-running, default 10s

# Trust Anchor: multi-signer threshold flow (k of n)
zero trust-anchor partial-sign --config ta1.toml
zero trust-anchor merge-once --config merge.toml [--period N]
zero trust-anchor merge-start --config merge.toml [--interval-secs N]   # long-running, default 10s
```

The merge process (whichever one ends up publishing) serves the signed consensus at `http://<publication_bind>/api/v1/consensus` — this is the URL your relays' and clients' `--dir` flag should point at.

### 5.4 Getting relay descriptors into the pipeline

Each relay, after `zero node install` (§3), submits its self-signed descriptor to the Admin DA:

```bash
zero node submit-descriptor --admin-da http://<admin-submission-bind>/submit
```

This also requires `dev-fixtures`. **Ordering matters**: every relay must install + submit before the first Trust Anchor round runs for a given period — a relay that joins mid-period is not retroactively added to that period's consensus.

### 5.5 Client/relay trust configuration

Every relay and client that will verify this authority set's signatures needs a `~/.zero_protocol/dirauth_roots.toml` (a `TrustedAuthoritySet{authorities, k}`) provisioned **before** it starts — this is what it trusts to check the consensus signature against, and it's separate from the authority processes' own private key files. Provision this identically across every participant's `~/.zero_protocol/` directory. As a shortcut in local dev, setting `ZERO_DEV_DIRAUTH=1` (also `dev-fixtures`-gated) opts a client into a built-in dev trust-root set instead of hand-writing this file.

---

## 6. Post-install checks

```bash
zero doctor                 # exits non-zero on failure — general health check
zero network validate       # exits non-zero if not all connectivity checks pass
zero ops validate           # R18 operational-readiness checklist
zero directory status       # shows what consensus/directory state this node currently sees
```

For metrics/monitoring endpoints, `zero monitor [--port 9090]` and `zero metrics serve [--port 9091]` are separate, opt-in commands (defaults 9090/9091 respectively) — keep these bound to loopback and firewalled off from the public interface unless you specifically intend to expose them, matching this project's own internal convention of loopback-only health endpoints.

---

## 7. Backup and upgrade

```bash
zero backup [--output <path>] [--encrypt]     # ZERO_BACKUP_PASSWORD env var, if --encrypt
zero restore <file> [--encrypted]
zero recover <file>                            # restore + validation in one step

zero node upgrade --check                      # reports rollback availability; set ZERO_UPGRADE_URL to enable a real network check
zero node upgrade                               # rollback point -> verify signature+hash -> atomic binary swap
zero node upgrade --rollback                    # revert to the last rollback point
```

`zero node upgrade` (no flags) creates a rollback point, verifies the new binary's Ed25519 signature and SHA-256 hash, and performs an atomic binary replace — automatically restoring the previous binary if any step fails. On Linux, the `zero-doctor.timer` unit installed in §3 also triggers this check periodically on its own; there's no Windows-side equivalent scheduled trigger, so a Windows operator relying on unattended upgrades needs to wire `zero node upgrade --check`/`zero node upgrade` into their own Task Scheduler job. Full detail: `27-persistence-backup-and-recovery.md`, `28-release-signing-and-upgrades.md`.

---

## Related Documentation

- `02-node-installation-and-identity.md` — the architecture/security rationale behind the install step this guide walks through operationally.
- `13-authoritative-nodes-and-pg5.md` — full Admin DA / Trust Anchor pipeline mechanics.
- `AUTHORITY_AND_CONSENSUS.md` — the governance-gap narrative behind why §5 is dev/test only.
- `17-nat-stun-and-mtu-handling.md` — networking/NAT/firewall mechanics referenced in §1/§3.4.
- `27-persistence-backup-and-recovery.md`, `28-release-signing-and-upgrades.md` — full detail behind §7.
- `01-core-architecture-and-cli.md` — the complete CLI surface, of which this guide covers only the installation/operations subset.
- `NODE_ROLES.md` — what each role actually does once running, referenced throughout.
