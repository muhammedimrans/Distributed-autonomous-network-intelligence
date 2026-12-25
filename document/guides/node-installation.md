# Zero Protocol v3.0: Node Installation & Mix Node Configuration Guide

> **Target Audience:** Network Operators, Systems Engineers, and Privacy Node Runners.  
> **Protocol Reference:** Zero Protocol v3.0 (`0.1.0-alpha.1`) | ADRs 0001–0017 | Architecture §1–§18  
> **Supported OS (node installation):** Linux with systemd (Debian 12+, Ubuntu 22.04+, RHEL 9+, Arch) and Windows Server 2022+. macOS is **not** supported for node installation: there is no macOS release binary and no launchd service unit.

---

> **New to this? Start with [Start Here: The Plain-English Guide](#start-here-the-plain-english-guide).**
> It explains what a node is, what is installed on your server and how a node joins the
> network, with no jargon. The numbered sections after it are the detailed reference.
>
> **Update note (current revision):** the guide now describes the **enrollment process**
> (`zero node enroll`: init → review → admin-issued one-time code → activate → verified status,
> ADR 0041), which replaced the manual admission steps (`zero admission add`). It is merged on
> `main`. The **npm launcher** (`@zero-protocol/node`, §0.6) and its publish workflow exist but
> are **not published**, and **no GitHub Release has been cut yet**, so the download-based
> routes (§0.2-§0.4) cannot fetch a release until the first `v*` tag is released.
> The release workflow builds default (operator) features only; the authority-side commands
> (`relay-admission`, `admin-da`, `trust-anchor`) need a build with `authority-live`.
> Sections §3 and §5.2 were corrected earlier against the CLI and config the binary actually
> implements; accuracy notes are inline.

## Table of Contents

- [Start Here: The Plain-English Guide](#start-here-the-plain-english-guide)
0. [Quick Install — No Repository Access Required](#0-quick-install--no-repository-access-required)
1. [Architecture & Node Roles Overview](#1-architecture--node-roles-overview)
2. [Hardware, OS & Network Prerequisites](#2-hardware-os--network-prerequisites)
3. [Building the Binary from Source](#3-building-the-binary-from-source)
4. [Universal Node Installation (`zero node install`)](#4-universal-node-installation-zero-node-install)
5. [Deep Dive: Configuring a High-Assurance Mix Node](#5-deep-dive-configuring-a-high-assurance-mix-node)
   - [5.1 Mix Node Operational Mechanics](#51-mix-node-operational-mechanics)
   - [5.2 Complete `node.toml` Reference](#52-complete-nodetoml-reference)
   - [5.3 Poisson Delay & Traffic Shaping Configuration](#53-poisson-delay--traffic-shaping-configuration)
   - [5.4 Linux Kernel & Network Tuning (`sysctl`)](#54-linux-kernel--network-tuning-sysctl)
   - [5.5 Systemd Service & Automated Lifecycle Management](#55-systemd-service--automated-lifecycle-management)
6. [Cryptographic Identity & Key Management](#6-cryptographic-identity--key-management)
   - [6.1 Dual Post-Quantum & Classical Keypairs](#61-dual-post-quantum--classical-keypairs)
   - [6.2 Key Protection at Rest (`key_protect` / Argon2id)](#62-key-protection-at-rest-key_protect--argon2id)
7. [Directory Authority Registration & Consensus Lifecycle](#7-directory-authority-registration--consensus-lifecycle)
8. [Observability, Prometheus Monitoring & Health Checks](#8-observability-prometheus-monitoring--health-checks)
9. [Multi-Node Deployment & Upgrades (`deploy_nodes.sh`)](#9-multi-node-deployment--upgrades-deploy_nodessh)
10. [Troubleshooting, Diagnostics & Recovery](#10-troubleshooting-diagnostics--recovery)

---

## Start Here: The Plain-English Guide

This part explains, without jargon, what a node is, what we put on your server, and how a
node is allowed to join the network. You do not need to know anything about cryptography.
Every technical term is explained the first time it appears, and there is a glossary at the
end of this part. The detailed, command-by-command sections (§0 onward) are for when you are
ready to actually do it.

### S1. What is this, in one minute?

Imagine you want to send a letter without anyone knowing both who you are and who you are
writing to. So you put the letter in an envelope addressed to the **last** person on a route,
put that in another envelope addressed to the person **before** them, and so on, like a set
of nesting dolls. Each person on the route opens **only their own envelope**. They learn
"pass this to the next person" and nothing else. No single person sees the whole trip.

Zero Protocol does exactly this for internet traffic. The people on the route are computers
called **nodes** (also called **relays**). When you run a node, you lend your server to the
network as one stop on that route.

### S2. The four jobs a node can do

| Job (role) | Think of it as | What it can see | What it cannot see |
|---|---|---|---|
| **Guard** | the front door | who is connecting to the network | where their traffic is going |
| **Mix 1** and **Mix 2** | the sorting rooms | which node sent a packet and which node gets it next | who the user is, or the final destination |
| **Exit** | the back door | the final website or service being visited | who the user is |

A **Mix** node also deliberately **holds each packet for a tiny random time and shuffles
packets** before sending them on. This makes it hard for someone watching the wires to match
"what went in" with "what came out" by timing. That shuffling is the main job of a mix node
(§5.1 has the details).

You choose **one** job for each server when you install it: `guard`, `mix`, or `exit`.

### S3. What we put on your server

When you install and enrol a node, these things appear. All of them belong to the special
user account `zero` (the install script creates it). The "home" folder is `/home/zero`.

| What | Where | Plain-English meaning | Secret? |
|---|---|---|---|
| The `zero` program | `/usr/local/bin/zero` | The node software itself | No |
| `node.toml` | `~/.zero_protocol/node.toml` | The node's **ID card and settings**: its role, its addresses, and its four key pairs (see S4). Only its owner can read it (permissions `600`) | **Yes** (holds private keys, locked with your passphrase) |
| `descriptor.json` | `~/.zero_protocol/descriptor.json` | The node's **public business card**: who it is, its role, its public address, and a signature proving the card is genuine | No, meant to be shared |
| `enrollment-request.json` | `~/.zero_protocol/enrollment/` | The **application form** you send to be allowed in. It is the business card plus your contact details | No, contains no private keys |
| `enrollment_state.json` | `~/.zero_protocol/` | A little **progress note** ("request created", "accepted by the Authority"...) | No |
| `dirauth_roots.toml` | `~/.zero_protocol/` | The **list of authorities you trust** (see S6). Written once, by checking a fingerprint you type in | No, but must be correct |
| `env` file | `/etc/zero_protocol/env` | Holds your **passphrase**. Readable by root only | **Yes** |
| Service file | `/etc/systemd/system/zero-<role>.service` | The instruction that makes the server start the node automatically and restart it if it crashes | No |

### S4. The keys (the "ID card" part)

A **key pair** is two linked numbers: a **public key** you can hand to anyone and a **private
key** you must never share. Something signed with the private key can be checked by anyone
using the public key, so the public key acts like a signature anyone can verify but nobody
can forge. A node has **four** key pairs: two for **signing** ("this really came from me")
and two for **agreeing on secret keys with other nodes**. Two of the four are "post-quantum",
meaning they are designed to stay safe even against future quantum computers.

| Pair | Used for |
|---|---|
| Ed25519 | Signing (classic, fast) |
| ML-DSA-65 | Signing (post-quantum) |
| X25519 | Agreeing on secrets with other nodes (classic) |
| ML-KEM-768 | Agreeing on secrets with other nodes (post-quantum) |

Your node's **fingerprint** is a short code made from its public keys. It is like a
**serial number for the node**: two different nodes never have the same one, and it is the
name the network uses for your node everywhere (for example `b2:0c74...`).

Your **passphrase** locks the private keys inside `node.toml`. If someone copies the file
but does not know the passphrase, the keys are unreadable. **Keep the passphrase backed up:
if you lose it, you lose the node's identity and have to start again.**

### S5. Two addresses: where it listens vs. where people find it

| Setting | Meaning | Example |
|---|---|---|
| `--bind` | The address the node **listens on inside your server** | `0.0.0.0:9001` ("listen on every network port of this machine, port 9001") |
| `--announce` | The **public address you tell the network**, the one the internet can actually reach | `203.0.113.50:9001` |

This is like a flat inside a big building. The bind address is "the flat is behind this door
inside the building". The announce address is "the street address on the letterhead". On
many servers they are different (a server can sit behind a router or use several IPs), so
the installer makes you state the announce address explicitly. The installer **refuses** a
wildcard like `0.0.0.0` as the announce address because nobody on the internet can connect
to "every address".

The port number is also a UDP port, so remember to **open that UDP port in your firewall**
(the installer does not change your firewall for you).

### S6. Who do we trust? (trust roots and the fingerprint check)

The network has a few **Directory Authorities**: servers that every hour (roughly) **vote**
on the official list of nodes that are allowed and healthy. That official list is called the
**consensus**. It is only believed if **enough authorities have signed it**.

To check those signatures, your node must already know the authorities' public keys. That
list is the **trust roots** (`dirauth_roots.toml`). This creates a chicken-and-egg problem:
how do you know the list you were given is genuine? The answer is the **roots fingerprint**,
a short code computed from the list.

1. The network operator gives you a **network profile** file (it includes the roots list).
2. The network operator **separately** tells you the roots fingerprint (for example by phone,
   or another channel that is not the same place you got the file).
3. When you run `enroll init`, you type that fingerprint in. The software computes it from
   the file itself. **If the two do not match, it refuses to install the roots.**

So even if someone tampered with the profile file on its way to you, the check stops it.

### S7. How a node joins, step by step

Five people or machines are involved:

| Who | Part in the story |
|---|---|
| **You, the Operator** | Own the server. Run the node. |
| **The Developer** | Looks at your application and decides whether to approve it. |
| **The Admin** | Hands out the one-time **access code** after the Developer approves. |
| **The Authority (Admin DA)** | The machine that accepts your node's business card, but only if you show a valid access code. |
| **The Directory** | The network's public noticeboard that shows the official consensus list. |

```
   YOU (Operator)                 DEVELOPER                  ADMIN                 AUTHORITY / DIRECTORY
        │                             │                        │                            │
 1. install + create identity         │                        │                            │
        │                             │                        │                            │
 2. "enroll init" writes the          │                        │                            │
    application form ───────────────► │                        │                            │
        │                      3. checks it: is the role,      │                            │
        │                         address, reachability OK?    │                            │
        │                      4. approves (or rejects) ─────► │                            │
        │                             │                  5. issues a one-time              │
        │ ◄──────────── access code (short-lived) ──────────── │   access code              │
        │                             │                        │                            │
 6. "enroll activate": you type the code  ───────────────────────────────────────────────► │
        │                             │                        │            7. checks code, accepts your card
        │                             │                        │                            │
        │                             │                        │            8. at the next vote, authorities
        │                             │                        │               put your node on the official list
 9. "enroll status" checks the signed list;                                                 │
    shows ACTIVE only if your node is really on it ◄─────────────────────────────────────── │
```

What each step really does:

1. **Install.** You put the `zero` program on the server and generate the node's identity
   (the four key pairs, locked with your passphrase). Nothing goes out to the network yet.
2. **`zero node enroll init`.** The software installs the trust roots (after the fingerprint
   check in S6), writes the service file so the node starts with the right directory address,
   and creates `enrollment-request.json`, the application form. **It contains no private key.**
   You send it to the Developer.
3. **Review (Developer).** The Developer imports your form and the software runs checks: is
   the role valid, is the public address sensible, is the UDP port **actually reachable**
   (the software tries to talk to your node), is the node's signature genuine, is the
   fingerprint or address already used by someone else, and is it in the same network block
   as nodes already in the list. Note that a reachable port proves *something answers there*;
   it does **not** prove the answering thing is your node. Identity is proven by the
   signature on the business card, not by the ping.
4. **Decision.** The Developer approves or rejects. A rejected request can never get a code.
5. **Access code (Admin).** The Admin issues a **one-time access code** with an expiry time
   (for example 30 minutes). The code is tied to *your* node: your fingerprint, your role and
   your endpoint. It cannot be used by any other node, and it works only once.
6. **`zero node enroll activate`.** You give the code to the software. It goes in
   **through stdin, a private file, or a hidden prompt, never typed into the command line**,
   because command lines can be seen by other users and saved in history. The software then
   sends your business card and the code to the Authority over a **secure (HTTPS)
   connection only**. It refuses to send the code over an unencrypted connection to a
   remote machine.
7. **Acceptance.** The Authority checks the code (valid, unexpired, unused, matches your
   node), accepts the card, and marks the code as used.
8. **Publication.** The authorities include your node the next time they vote, which takes
   up to about an hour in production.
9. **`zero node enroll status`.** The software downloads the official list, **checks the
   signatures itself**, and only then says `ACTIVE` if your fingerprint is in it. It never
   just believes "the Authority said OK".

### S8. What the status words mean

| Status | Meaning in plain English | What to do |
|---|---|---|
| `REQUEST_CREATED` | Your application exists but has not been sent with an access code yet | Wait for the Admin's code, then `enroll activate` |
| `WAITING_FOR_CONSENSUS` | The Authority accepted you. You are not on the official list **yet** | Wait (up to about an hour), run `status` again |
| `ACTIVE` | You are on the signed official list. The node is part of the network | Nothing. Keep it running |
| `REMOVED_FROM_CONSENSUS` | You used to be on the list and now are not | Check the node is running and reachable |
| `UNVERIFIABLE` | The software could **not safely tell** (directory unreachable, trust roots missing, or the list failed its signature check) | Read the reason it prints. Never treat this as "active" |

### S9. How we keep it safe (why each rule exists)

| Rule | Why |
|---|---|
| The passphrase and access code are **never** accepted as command-line arguments | Other users of the machine can see command lines, and shells save history |
| The access code is **one-time, short-lived and bound to your node** | A stolen or leaked code is useless to anyone else, and useless later |
| The code is only sent over **HTTPS** (or to the same machine) | Otherwise anyone on the path could read it |
| Trust roots are accepted only if the **fingerprint matches** | A tampered profile cannot swap in fake authorities |
| `ACTIVE` needs a **signature-verified** list | A fake directory cannot trick the node into saying it is active |
| A node's public keys come from the **verified list**, never from what a peer says about itself | Otherwise an attacker could introduce themselves with their own key |
| Private key files are created with permission `600` (owner only) | Other users on the server cannot read them |
| The installer never starts the node without trust roots | The node refuses to run without them and would only crash in a loop |
| Logs never contain IP addresses of users, destinations, packet contents, circuit IDs or keys | Privacy of the network's users |

### S10. Three ways to install (pick one)

| Route | Good for | Status today |
|---|---|---|
| **`install.sh`** (§0.2) | Most Linux servers: one command downloads, verifies and installs, creates the `zero` user and, when you give it `--network`, runs `enroll init` and starts the service | Works; needs a published release to download from |
| **npm launcher** `@zero-protocol/node` (§0.6) | People who already use Node.js and `npx`. It is only a **launcher**: it checks the program's checksum, then runs the very same `zero` program | Built and tested; **not published yet** |
| **By hand** (§0.4) | People who want to read and run every step themselves | Works; needs a published release |

All three end up running the same program and the same `zero node enroll` commands.

### S11. Glossary

| Term | Meaning |
|---|---|
| **Node / relay** | A server that passes encrypted packets along the route |
| **Role** | The node's job: Guard, Mix or Exit |
| **Descriptor** | The node's signed public business card |
| **Fingerprint** | A short serial number computed from the node's public keys |
| **Consensus** | The official list of nodes, signed by enough authorities |
| **Directory Authority (DirAuth)** | A server that helps vote on and sign the consensus |
| **Trust roots** | The list of authority public keys your node trusts |
| **Admin DA / Authority** | The machine that accepts a descriptor when shown a valid access code |
| **Access code** | A one-time, short-lived password for one specific node's enrolment |
| **Bind / announce** | Where the node listens / what address it tells the world |
| **systemd** | The part of Linux that starts programs at boot and restarts them |
| **UDP port** | The numbered "door" a program listens on; must be open in the firewall |
| **Passphrase** | The secret that locks the private keys on disk |

---

## 0. Quick Install — No Repository Access Required

This is the recommended path for a node operator who only needs to **run**
a relay — not read or modify its source. It uses a pre-built binary
published by this repository's own CI/CD pipeline as a public GitHub
Release asset. You never clone the repository, never install a Rust
toolchain, and are never granted repository code access.

### 0.1 What CI/CD actually produces (checked against this repository's own workflows)

| Path | Trigger | Produces | Who can get it |
|---|---|---|---|
| `.github/workflows/release.yml` | pushing a `v*` git tag, or manual dispatch | `zero-<tag>-linux-x86_64.tar.gz`, `zero-<tag>-linux-aarch64.tar.gz`, `zero-<tag>-windows-x86_64.zip` (bundles `wintun.dll`), plus `SHA256SUMS.txt` — all attached to a public GitHub Release | Anyone with the release page URL, no repository access needed — this is the intended distribution path and what the scripts below use |
| `.github/workflows/ci.yml`'s `release-artifact` job | every push | a `zero-binary-<commit-sha>` Linux x86_64 build artifact, with `SHA256SUMS.txt` and a `BUILD_INFO.txt` (commit/branch/toolchain/timestamp) | Anyone with **read** access to the repository's Actions tab — narrower audience than a tagged release, useful for testing an unreleased commit |

The Linux Release build targets `x86_64-unknown-linux-musl` /
`aarch64-unknown-linux-musl` — statically linked, no glibc/OpenSSL runtime
dependency on the target host. This was independently rebuilt and smoke
tested (`zero doctor`) against the musl target as part of writing this
revision.

**Accuracy note**: an earlier revision of `release.yml` packaged a binary
named `zero-node`/`zero-node.exe`, which does not match the binary this
crate actually builds (`Cargo.toml`'s `[[bin]] name = "zero"`) — a tagged
release built with that workflow would have failed at the packaging step.
This has been corrected in `release.yml` as part of this revision; the
binary name is `zero` (Linux) / `zero.exe` (Windows) throughout.

### 0.2 One-line install (Linux)

```bash
curl -fsSL https://raw.githubusercontent.com/muhammedimrans/Distributed-autonomous-network-intelligence/main/install.sh \
  | sudo bash -s -- --role guard --version latest
# --role: guard | mix | exit      --version: a release tag (e.g. v0.1.0) or "latest"
```

This script (`install.sh` at the repository root) downloads the correct release asset for
your CPU, **verifies its SHA-256 checksum against the release's own `SHA256SUMS.txt` before
installing anything**, creates the `zero` system user the generated systemd unit requires (the
raw `zero node install` command does **not** create it), and generates a random key-encryption
passphrase if you did not supply one via `ZERO_KEY_PASSPHRASE` (so keys are never written in
plaintext; it is saved to `/etc/zero_protocol/env`, mode 600). It does **not** modify your
firewall: open the relay's UDP port yourself (`ufw allow 9001/udp` or equivalent).

Extra options (all optional):

| Option | Meaning |
|---|---|
| `--announce IP:PORT` | The public address written into the signed descriptor. **Required** if `--bind` is a wildcard such as `0.0.0.0` (the default) |
| `--bind IP:PORT` | The local listen address (default `0.0.0.0:<role port>`) |
| `--network FILE --roots-fingerprint HEX --contact TEXT` | Run `zero node enroll init` for you: install the trust roots (only if the fingerprint matches), create the enrollment request, then **start the service**. Needs all three, plus `--announce`. Optional `--provider`, `--region` |

Without `--network` the script installs the identity and service file but **does not start the
service**: there are no trust roots yet, and the node refuses to run without them, so starting
it would only crash in a loop. Run `zero node enroll init` (§0.5) afterwards.

The passphrase is never accepted on the command line (`--passphrase` is refused). It travels
only in the environment and is never visible in the process list.

### 0.3 One-line install (Windows, PowerShell as Administrator)

```powershell
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/muhammedimrans/Distributed-autonomous-network-intelligence/main/install.ps1" -OutFile install.ps1
.\install.ps1 -Role guard -Version latest
```

This script (`install.ps1` at the repository root — fixed in this
revision) downloads and checksum-verifies the Windows release asset
(which bundles `wintun.dll` alongside `zero.exe`, since `zero.exe` loads
it from its own directory), installs to `C:\Program Files\ZeroProtocol`,
runs `zero.exe node install`, opens the Windows Firewall UDP port, and
registers a Scheduled Task (`ZeroProtocol-<role>`) so the relay restarts
on failure and survives reboots — there is no native Windows Service
wrapper in this codebase, so Task Scheduler is the supported persistence
mechanism here (see §4.2/§9's Windows note).

### 0.4 Manual install, without either script

If you'd rather not run a script from the internet, download and verify
the same assets by hand:

```bash
# Linux example — replace <tag> and <arch> (x86_64 or aarch64):
curl -fsSLO https://github.com/muhammedimrans/Distributed-autonomous-network-intelligence/releases/download/<tag>/zero-<tag>-linux-<arch>.tar.gz
curl -fsSLO https://github.com/muhammedimrans/Distributed-autonomous-network-intelligence/releases/download/<tag>/SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf zero-<tag>-linux-<arch>.tar.gz
sudo install -m 755 bin/zero /usr/local/bin/zero
```

Then continue from §4 below (`zero node install --type <role> --bind
<addr>`), creating the `zero` system user yourself first if you intend to
use the generated systemd unit as-is (§4.2's accuracy note).

### 0.4.1 Verifying release integrity

Every release carries `SHA256SUMS.txt` — always verify against it before
running a downloaded binary (`sha256sum -c` on Linux, `Get-FileHash` on
Windows, both shown above). Both installer scripts refuse to proceed if
the checksum doesn't match.

---

### 0.5 Node enrollment (`zero node enroll`)

> **Status: implemented and merged on `main`; no release is published yet.** Until the first
> `v*` release exists, the one-line installers in §0.2-§0.3 cannot download a binary (build from
> source, §3, meanwhile). There is no portal or web application. The npm launcher (§0.6) is built
> but unpublished. Design and trace: `document/decisions/0041-node-installer-package.md`.
> (A plain-English walk-through of this flow is in **Start Here**, S7.)

Prerequisites from the network operator, obtained over independent channels:
a `network-profile.toml` (consensus URL, Admin DA submission URL, DirAuth trust roots) and
the **roots fingerprint** (`zero node enroll fingerprint --network profile.toml`, run by
the network operator and published separately from the profile).

```bash
# 1. Operator, on the server. --bind is the LOCAL listen address; --announce is the public
#    ip:port written into the signed descriptor. The key passphrase comes from the
#    environment (export ZERO_KEY_PASSPHRASE) - never from an argument.
zero node enroll init --role guard --bind 0.0.0.0:9001 --announce 203.0.113.10:9001 \
     --network network-profile.toml --roots-fingerprint <hex> --contact ops@example.net
#    -> identity + fingerprint generated locally, trust roots installed only if the
#       fingerprint matches, service unit gets --dir, and enrollment-request.json is
#       written (public signed descriptor + contact; no private keys).
#    Start the node (systemctl start zero-guard.service; install.sh already does this when
#    given --network) and send the request file to the Developer.

# 2. Developer / Admin on the authority host (built with --features authority-live)
zero relay-admission request import enrollment-request.json
zero relay-admission request review  <id> [--dir https://consensus.example]
zero relay-admission request approve <id> --reviewer <name>     # or: reject <id> --reviewer <name> --reason <text>
zero relay-admission issue <id> --ttl 30m --code-file code.txt  # short-lived, one-time code

# 3. Operator: the code goes on stdin, from a 0600 file, or a hidden prompt - never argv
zero node enroll activate --access-code-stdin
zero node enroll status     # ACTIVE only when the node is in the signature-verified consensus
```

`review` checks the requested role, IP:port, UDP reachability (IPv4), the /16 (IPv6 /32)
overlap against a verified consensus (advisory), and duplicate fingerprints/endpoints. The
code is the existing admission token, additionally bound to the approved request,
fingerprint, role and endpoint, with an expiry, and redeemable once. Acceptance by the
Authority is immediate; publication takes up to about an hour in production, and `status`
reports `WAITING_FOR_CONSENSUS` until then.

| Item | State |
|---|---|
| `zero node enroll init / activate / status / fingerprint` | implemented (operator binary, default features) |
| `zero relay-admission request ... / issue` | implemented (authority build only) |
| Published, signed release; `install.ps1` enrollment | not started |
| npm launcher `@zero-protocol/node` (`packaging/npm`) | built and tested (19 tests); publish workflow written; **not published** (npm org created; needs a release and a first publish). Linux x64/arm64 only |
| Access code transport to the Admin DA | the client accepts only `https://` (or `http://` to loopback); the Admin DA itself stays plain HTTP on loopback behind a TLS reverse proxy (see below) |
| Platforms | Linux (systemd) and Windows only. macOS is **not** supported (no binary, no launchd unit) |

**Admin DA transport boundary (for the network operator).** The Admin DA serves plain HTTP by
design (ADR 0034). Never bind `submission_bind` to a public address on its own. Bind it to
loopback and publish it only through a TLS-terminating reverse proxy, for example (nginx):

```nginx
server {
    listen 443 ssl;
    server_name admin-da.example.net;          # the host in network-profile.toml
    ssl_certificate     /etc/letsencrypt/live/admin-da.example.net/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/admin-da.example.net/privkey.pem;
    location = /submit {
        proxy_pass http://127.0.0.1:8091;      # submission_bind = "127.0.0.1:8091"
        client_max_body_size 256k;
    }
}
```

and set `admin_da_submit_url = "https://admin-da.example.net/submit"` in the profile. The
client refuses any other scheme for a non-loopback host, so an access code is never sent in
cleartext; `zero node enroll init` rejects such a profile before creating anything.

**Roster and record locking.** All writers of `relay_admission.toml` (the Admin DA and every
`relay-admission` subcommand) and of the request records take a cross-process lock, so
concurrent `admit` / `issue` / `approve` / redemptions cannot overwrite each other. Do not edit
these files by hand while the Admin DA is running.

**`status` outcomes.** `REQUEST_CREATED` (no network needed) - `WAITING_FOR_CONSENSUS` (accepted;
directory has nothing published yet, or the verified consensus does not list the node yet) -
`ACTIVE` (listed in the signature-verified consensus) - `UNVERIFIABLE` with the cause
(unreachable directory, directory error, trust roots missing, or a document that failed
verification - do not trust that one).

### 0.6 The npm launcher (`@zero-protocol/node`) - not published yet

For people who already use Node.js. It is **only a launcher**: it finds the right `zero`
program for your CPU, **checks its SHA-256 against a value pinned inside the package**, and
runs it. All logic stays in the Rust program, so every command in §0.5 works the same way.

```bash
export ZERO_KEY_PASSPHRASE=...        # environment only, never an argument
npx @zero-protocol/node node enroll init --role guard --announce <public-ip:port> \
     --network network-profile.toml --roots-fingerprint <hex> --contact <text>
npx @zero-protocol/node node enroll activate --access-code-stdin
npx @zero-protocol/node node enroll status
```

What it guarantees (each is covered by an automated test):

- **No install-time code.** The package has no `postinstall` or other lifecycle script.
- **No `sudo`, no network, no service start.** It never elevates, never downloads anything
  itself, never starts or stops a service and never prints your arguments.
- **Fail closed.** A missing, changed or unpinned binary is refused with a clear message.
- **Linux x64 and arm64 only.** On macOS or Windows it says so and stops.

The systemd unit expects the binary at `/usr/local/bin/zero`. Put the verified one there
explicitly as root, instead of running the launcher under `sudo` (`sudo npx` is discouraged):

```bash
sudo install -m 0755 "$(npx @zero-protocol/node --zero-node-which)" /usr/local/bin/zero
```

For maintainers: how it is built and published (manual, reviewed, with provenance) is in
`packaging/npm/README.md` and `.github/workflows/publish-npm.yml`.

---

## 1. Architecture & Node Roles Overview

Zero Protocol v3.0 is a decentralized, post-quantum onion-routing and mixnet protocol. The network is built on **4 routing node roles** along with Directory Authorities:

```
                  ┌─────────────────────────────────────────────────────────────────┐
                  │                 Directory Authorities (k-of-n)                  │
                  │   Consensus Voting (60 min) · Shared Randomness · JCS (RFC 8785) │
                  └───────────────┬─────────────────┬─────────────────┬─────────────┘
                                  │                 │                 │
    ┌─────────────────────────────┴─────────────────┼─────────────────┴────────────────────────────┐
    ▼                                               ▼                                              ▼
┌──────────────┐                             ┌──────────────┐   ┌──────────────┐            ┌──────────────┐
│  Guard Node  │ ──────────────────────────► │  Mix Node 1  │──►│  Mix Node 2  │ ─────────► │  Exit Node   │
│  (Hop 1)     │                             │  (Hop 2)     │   │  (Hop 3)     │            │  (Hop 4)     │
├──────────────┤                             ├──────────────┤   ├──────────────┤            ├──────────────┤
│ Observes:    │                             │ Observes:    │   │ Observes:    │            │ Observes:    │
│ Client IP    │                             │ Prev/Next IP │   │ Prev/Next IP │            │ Prev IP only │
│ Zero Target  │                             │ Zero Target  │   │ Zero Target  │            │ Target IP    │
│ Fast Forward │                             │ Poisson Exp  │   │ Poisson Exp  │            │ Cleansed Egress│
└──────────────┘                             └──────────────┘   └──────────────┘            └──────────────┘
```

### Node Roles (4 Nodes: Guard, Mix 1, Mix 2, Exit):

| Node Role | Primary Function | Active Privacy Profiles | Key Latency Factor | Compensation Multiplier |
| :--- | :--- | :--- | :--- | :--- |
| **Guard / Entry** (Port 9001) | Ingress point, hop-1 transport adaptation, client replay filter | L1, L2, L3 | Zero delay (Wire-speed) | 1.25× Capacity-based |
| **Mix 1 (Relay / Mix)** (Port 9002) | Intermediate hop, Adiantum forward/backward peel, Poisson batch shuffling | L2 (as single Mix), L3 | Poisson Exp delay ($\mathrm{Exp}(\lambda)$) / Fast forward | 1.35× Mix incentivized |
| **Mix 2 (Mix)** (Port 9003) | Second mix hop for maximum onion depth and loop reflection | L3 (4-hop circuit) | Poisson Exp delay ($\mathrm{Exp}(\lambda)$) | 1.35× Mix incentivized |
| **Exit Node** (Port 9004) | Final peeling, userspace IP egress, TCP MSS clamping (1180B), Safe Exit Firewall | L1, L2, L3 | Upstream egress RTT | 1.50× Risk compensated |
| **DirAuth** | Consensus voting, descriptor validation, shared randomness generation | Infrastructure | 60-minute epochs | Governance |

### Privacy Profiles (L1 to L3):

As mandated by Architecture §12 and ADR 0014, Zero Protocol v3.0 defines exactly **3 canonical privacy profiles (L1 to L3)**:
- **L1 — Fast (2 hops)**: `Client → Guard → Exit` (Low latency, VoIP / Streaming)
- **L2 — Standard (3 hops, Default)**: `Client → Guard → Mix 1 → Exit` (General Web Browsing)
- **L3 — Maximum (4 hops)**: `Client → Guard → Mix 1 → Mix 2 → Exit` (Maximum Onion Protection, Loops & Active Traffic-Analysis Defenses)

---

## 2. Hardware, OS & Network Prerequisites

### 2.1 Recommended Hardware Sizing

| Role | CPU Cores | RAM | Storage (NVMe/SSD) | Network Bandwidth | Public IPv4 / IPv6 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Guard Node** | 4 vCPU (AES-NI) | 4 GB | 40 GB NVMe | 1 Gbps unmetered | 1 Dedicated /32 or /128 |
| **Mix Node 1** | 4 vCPU (AVX2/AES-NI) | 4 GB | 40 GB NVMe | 1 Gbps unmetered | 1 Dedicated /32 or /128 |
| **Mix Node 2** | 4 vCPU (AVX2/AES-NI) | 4 GB | 40 GB NVMe | 1 Gbps unmetered | 1 Dedicated /32 or /128 |
| **Exit Node** | 4–8 vCPU | 8 GB | 80 GB NVMe | 1–10 Gbps unmetered | Clean IP (not flagged) |
| **Directory Authority** | 4 vCPU | 8 GB | 100 GB NVMe | 100 Mbps high SLA | Static IP, multi-jurisdiction |

### 2.2 System & Port Requirements

- **Operating System:** Linux x86_64 or aarch64 (Ubuntu 22.04 LTS, Debian 12, or Rocky Linux 9 recommended).
- **Firewall Ingress Ports (4 Nodes Topology):**
  - `9001/UDP` (Guard Node: `zero-guard`)
  - `9002/UDP` (Mix 1 Node: `zero-mix1`)
  - `9003/UDP` (Mix 2 Node: `zero-mix2`)
  - `9004/UDP` (Exit Node: `zero-exit`)
  - `443/UDP` & `443/TCP` (Transport Morphing / Obfs4 / TLS 1.3 Cover)
  - `9100/TCP` (Prometheus Metrics — **Internal Loopback or VPN Only**)
  - `22/TCP` (SSH Administration)

---

## 3. Building the Binary from Source

**This section is for maintainers who have repository access and want to
build or modify the binary themselves.** If you only need to run a node,
use §0 instead — it never requires cloning the repository.

### 3.1 Install Toolchain & Dependencies

```bash
# Update system packages
sudo apt update && sudo apt install -y build-essential pkg-config libssl-dev git curl ufw

# Install official Rust toolchain (Rust 2021 edition required)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"

# Verify toolchain
rustc --version # Must be >= 1.75.0
cargo --version
```

### 3.2 Clone & Build Optimized Release Binary

```bash
# Clone the repository (requires repository access)
git clone https://github.com/muhammedimrans/Distributed-autonomous-network-intelligence.git zero_protocol
cd zero_protocol

# Compile release binary with full optimizations & native crypto flags
RUSTFLAGS="-C target-cpu=native -C opt-level=3" cargo build --release

# Verify binary integrity
ls -lh target/release/zero
sha256sum target/release/zero

# Install binary to standard system path
sudo cp target/release/zero /usr/local/bin/zero
sudo chmod 755 /usr/local/bin/zero
```

---

## 4. Universal Node Installation (`zero node install`)

Zero Protocol features an automated, hardened installer: `zero node install`.

### 4.1 Running the Automated Installer

```bash
# Example 1: Install as a Mix Node on Port 9003 (public address 203.0.113.50)
sudo zero node install --type mix --bind 0.0.0.0:9003 --announce 203.0.113.50:9003

# Example 2: Install as a Guard Node on Port 9001
sudo zero node install --type guard --bind 0.0.0.0:9001 --announce 203.0.113.50:9001

# Example 3: Install as an Exit Node on Port 9004
sudo zero node install --type exit --bind 0.0.0.0:9004 --announce 203.0.113.50:9004
```

Options: `--bind` is the **local** listen address; `--announce` is the **public** `ip:port`
written into the signed descriptor (required when `--bind` is a wildcard); `--dir <url>`
sets the consensus URL used by the service; `--no-service` writes the identity and config
but no systemd unit. To join a network, prefer **`zero node enroll init`** (§0.5), which does
all of this *and* installs the trust roots and creates the application form. The old manual
`zero admission add` step is no longer part of the process.

### 4.2 What the Installer Executes Automatically:

> **Accuracy note**: `zero node install` itself (the compiled binary's own
> command) does **not** create the `zero` system user — the generated
> systemd unit hardcodes `User=zero`, but nothing in the binary creates
> that account. Running `zero node install` directly without first
> creating this user will produce a service unit that fails to start.
> The `install.sh`/`install.ps1` scripts in §0 handle this step for you;
> if you invoke `zero node install` directly instead, create the user
> yourself first: `sudo useradd --system --home-dir /home/zero
> --create-home --shell /usr/sbin/nologin zero`.

1. **System User Creation:** performed by the §0 installer scripts before invoking `zero node install` — not by the `zero` binary itself (see accuracy note above). The resulting user has no shell access (`/usr/sbin/nologin`).
2. **Directory Structure:** `zero node install` writes identity/config to `~/.zero_protocol/` (i.e. the home directory of whichever user runs the command — `$HOME` on Linux, `%USERPROFILE%` on Windows); it does not additionally write to `/etc/zero_protocol/` — that path is used only for the systemd unit's optional `EnvironmentFile` (§5.3), a separate location the operator manages.
3. **Cryptographic Identity Generation:**
   - Ed25519 Signing Keypair (RFC 8032)
   - ML-DSA-65 Post-Quantum Signing Keypair (FIPS 204)
   - X25519 Diffie-Hellman Keypair (RFC 7748)
   - ML-KEM-768 Post-Quantum Key Encapsulation Keypair (FIPS 203)
4. **Key Protection:** Applies Argon2id passphrase encryption if `ZERO_KEY_PASSPHRASE` is set.
5. **Systemd Service Unit:** Generates `/etc/systemd/system/zero-<role>.service` with security sandboxing (`MemoryMax=512M`, `LimitNOFILE=65536`).
6. **Automated Timers:** Installs backup and diagnostic timers (`zero-backup.timer`, `zero-doctor.timer`).

---

## 5. Deep Dive: Configuring a High-Assurance Mix Node

A **Mix Node** is the mathematical core of Zero Protocol's timing-correlation defense. Unlike simple FIFO packet forwarders, a Mix Node disrupts packet arrival-departure correlations.

### 5.1 Mix Node Operational Mechanics

```
Incoming Cell Stream (Bursty) 
           │
           ▼
 ┌─────────────────────────────────────────────────────────────┐
 │ 1. Layer Peeling (Adiantum Wide-Block SPRP)                │
 │    Decrypt 1280B payload using Hop Session Key k_fwd       │
 └──────────────────────────────┬──────────────────────────────┘
                                │
                                ▼
 ┌─────────────────────────────────────────────────────────────┐
 │ 2. Memoryless Poisson Delay Generator (Exp(λ))              │
 │    Draw random hold duration: t_hold = -ln(U) / λ           │
 │    L3 Profile (λ = 1/40 ms): Mean delay = 40 ms             │
 └──────────────────────────────┬──────────────────────────────┘
                                │
                                ▼
 ┌─────────────────────────────────────────────────────────────┐
 │ 3. Randomized Batch Shuffling (mix_local.rs)                │
 │    Accumulate cells until release_at <= Instant::now()      │
 │    Execute Fisher-Yates shuffle on release batch            │
 └──────────────────────────────┬──────────────────────────────┘
                                │
                                ▼
 ┌─────────────────────────────────────────────────────────────┐
 │ 4. Constant-Rate Packet Scheduler (200 cells/sec)           │
 │    Inject RELAY_COVER dummy cells when queue is empty       │
 └──────────────────────────────┬──────────────────────────────┘
                                │
                                ▼
Forwarding to Next Hop (Mix 2 / Exit)
```

### 5.2 Complete `node.toml` Reference

The configuration file resides at `~/.zero_protocol/node.toml` (or `/home/zero/.zero_protocol/node.toml`).

> **Accuracy note**: the schema shown below (`[network]`/`[privacy]`/
> `[security]`/`[monitoring]` sections) describes a **target configuration
> surface**, not what the shipped binary writes or reads today. The
> current, real `node.toml` (`src/node_install.rs::NodeConfig`) is
> considerably simpler:
> ```toml
> [identity]
> signing_pk = "..."          # hex Ed25519 verifying key
> signing_sk = "..."          # hex Ed25519 signing key (key-protect wrapped)
> ml_dsa65_pk = "..."         # hex ML-DSA-65 verifying key
> ml_dsa65_sk = "..."         # hex ML-DSA-65 seed (wrapped)
> x25519_pk = "..."           # hex X25519 public key
> x25519_sk = "..."           # hex X25519 secret key (wrapped)
> ml_kem_768_pk = "..."       # hex ML-KEM-768 encapsulation key
> ml_kem_768_sk = "..."       # hex ML-KEM-768 decapsulation key (wrapped)
> role = "mix"                # "guard" | "mix" | "exit"
> bind_addr = "0.0.0.0:9003"
> created_at = 1773489120
>
> admission_token = "..."     # optional
> dir_url = "https://dir.zero.network"   # written at install time; overridden
>                                          # at runtime by `zero node <addr> --dir <url>`
> log_level = "info"
> announce_addr = "203.0.113.50:9003"   # public ip:port in the signed descriptor (empty = same as bind_addr)
> ```
> `node.toml` is created with permissions `600` (owner only) because it holds the private keys.
> The runtime does not read `dir_url` from it: the service file's `--dir` argument is what the
> running node uses.
> There are no `[network]`, `[privacy]`, `[security]`, or `[monitoring]`
> TOML sections today. The equivalent runtime behavior those sections
> describe is controlled differently in the current implementation:
> mixing/privacy level via the `zero node <addr> <level>` positional
> argument (§5.3, §5.5's `ExecStart`), directory/consensus source via
> `--dir <url>`, key protection via the `ZERO_KEY_PASSPHRASE` environment
> variable (§6.2), and metrics via `--monitor-port <port>`. Editing the
> TOML block below by hand will not currently change node behavior — it
> is included here as illustrative of the intended future configuration
> surface, which is why it remains in this document rather than being
> deleted outright.

```toml
# =============================================================================
# Zero Protocol v3.0 - Mix Node Configuration (node.toml)
# =============================================================================

[identity]
# Node Role: "mix" | "guard" | "exit" (relay functionality is embedded in mix)
role = "mix"

# Bind address for onion traffic (0.0.0.0 listens on all interfaces)
bind_addr = "0.0.0.0:9003"

# Public routable IP/Port advertised to Directory Authorities via NodeAd.
# If omitted or 0.0.0.0, the node automatically performs STUN public IP discovery.
# announce_addr = "204.168.174.147:9003"

# Dual Signing Public Keys (Generated automatically on first install)
signing_pk = "8480c9df52fa267efff84686618d6753094f513d351caad606cea42a51440c30"
ml_dsa65_pk = "7a3f...1952_bytes_hex...b291"

# X25519 Key Exchange Public Key
x25519_pk = "600eed32a2e20025f7075e58ef6645597582ad5e30cfce017bb92173f6d74469"

# Creation Epoch Timestamp
created_at = 1773489120

[network]
# Directory Authority Cluster URL or In-Network Consensus Seed
dir_url = "https://dirauth.zero.network/v3/consensus"

# Discovery Mode: "dht" (v3.0 standard) | "legacy" (bootstrap seed mode)
directory_mode = "dht"

# Upstream DNS-over-HTTPS servers for background lookups
doh_servers = [
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/dns-query",
    "https://dns.quad9.net/dns-query"
]

[privacy]
# Default operational privacy level for node mixing logic:
# 2 = L2 Standard 3-hop circuit
# 3 = L3 Maximum 4-hop circuit (Mean 40ms Poisson delay + Dummy Cover Loops)
default_level = 3

# Enforce constant-rate link padding (RateLadder Step 1: 200 cells/second)
traffic_shaping = true

# Cover traffic injection rate (packets per minute)
loop_rate_per_min = 4

[security]
# Enable encrypted key store at rest (Argon2id KDF)
key_protection = true

# Replay cache capacity (sliding window entries)
replay_window_size = 65536

# Maximum pending unauthenticated handshake sessions
max_pending_handshakes = 4096

# Handshake timeout in seconds
handshake_ttl_secs = 30

[monitoring]
# In-process Prometheus telemetry server (Binds to loopback only)
enable_metrics = true
monitor_port = 9100

# Log level: "error" | "warn" | "info" | "debug" | "trace"
log_level = "info"
```

### 5.3 Poisson Delay & Traffic Shaping Configuration

> **Accuracy note**: `ZERO_MIX_LEVEL`, `ZERO_POISSON_LAMBDA`,
> `ZERO_MAX_MIX_DELAY_MS`, and `ZERO_MONITOR_PORT` below are **not read by
> the current binary** (confirmed: none of these names appear anywhere in
> `src/`). The real, current mechanism for the first two is: mixing/delay
> behavior is derived from the privacy level passed positionally to `zero
> node <addr> <level>` (§5.5's `ExecStart` line — `2` = L2, `3` = L3),
> which selects a per-level Poisson mean delay in `src/privacy.rs`; it is
> not independently tunable via an environment variable today. The
> monitor port is a real, working flag, but it's `--monitor-port <port>`
> on the `zero node` command line (§5.5), not an env var. `ZERO_KEY_PASSPHRASE`
> below **is** real and does exactly what's described.

```bash
# /etc/zero_protocol/env

# Set node encryption passphrase
ZERO_KEY_PASSPHRASE="Your-Secure-Random-Passphrase-Here"

# Set mixing profile override (2 = L2 Standard, 3 = L3 Maximum Mixnet)
ZERO_MIX_LEVEL=3

# Set Custom Poisson Lambda (inverse of mean delay in milliseconds)
# Default for L3 is 0.025 (40ms mean delay). Set to 0.010 for 100ms mean delay.
ZERO_POISSON_LAMBDA=0.025

# Max batch holding duration before forced flush (milliseconds)
ZERO_MAX_MIX_DELAY_MS=50

# In-process monitor port
ZERO_MONITOR_PORT=9100
```

### 5.4 Linux Kernel & Network Tuning (`sysctl`)

Mix nodes handle high volumes of concurrent UDP datagrams. Apply high-throughput network buffers to eliminate packet drops:

Create `/etc/sysctl.d/99-zero-mixnode.conf`:

```ini
# Increase socket receive and send buffers for 1320B WireCells
net.core.rmem_max = 67108864
net.core.wmem_max = 67108864
net.core.rmem_default = 33554432
net.core.wmem_default = 33554432

# Increase UDP backlog and network device queue
net.core.netdev_max_backlog = 100000
net.core.somaxconn = 65535

# Enable BBR congestion control and fq queuing
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr

# Increase epoll and file descriptor limits
fs.file-max = 2097152

# Disable ICMP redirects & enable IP forwarding (if routing exit)
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.ip_forward = 1
```

Apply the tuning immediately:
```bash
sudo sysctl --system
```

Set file descriptor limits in `/etc/security/limits.d/99-zero.conf`:
```ini
zero    soft    nofile    65536
zero    hard    nofile    65536
```

### 5.5 Systemd Service & Automated Lifecycle Management

The installer writes `/etc/systemd/system/zero-<role>.service`. This is what it really generates
(example for a guard; the `--dir` value comes from the network profile):

```ini
[Unit]
Description=Zero Protocol guard node
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/zero node 0.0.0.0:9001 --type guard --dir https://dir.example.net
Restart=on-failure
RestartSec=5s
RestartLimitIntervalSec=60s
StartLimitBurst=5
TimeoutStopSec=30
KillMode=mixed
User=zero
MemoryMax=512M
LimitNOFILE=65536
EnvironmentFile=-/etc/zero_protocol/env

[Install]
WantedBy=multi-user.target
```

In plain words: run `zero` as the unprivileged user `zero`, restart it if it crashes (waiting 5
seconds, giving up after 5 tries in a minute), cap its memory at 512 MB, allow many open
sockets, and read the passphrase from `/etc/zero_protocol/env`.

**Optional hardened variant (not generated, not validated by this project's tests; try it on
a spare server first).** Adding sandboxing directives such as `ProtectSystem=strict`,
`ProtectHome=read-only`, `ReadWritePaths=/home/zero/.zero_protocol`, `PrivateTmp=true`,
`ProtectKernelTunables=true` and `ProtectControlGroups=true` to the `[Service]` section limits
what a compromised node could touch. Add `--monitor-port 9100` to `ExecStart` to expose the
metrics endpoint (§8).

Enable and start the service:
```bash
sudo systemctl daemon-reload
sudo systemctl enable zero-mix.service
sudo systemctl start zero-mix.service

# Check real-time service status
sudo systemctl status zero-mix.service
```

---

## 6. Cryptographic Identity & Key Management

### 6.1 Dual Post-Quantum & Classical Keypairs

> **Where the keys actually are.** A node installed with `zero node install` or
> `zero node enroll init` keeps its four key pairs **inside `node.toml`** (`[identity]`), and
> the running node logs `Using installed identity from node.toml`. The per-port `node_<port>*.key`
> files below are the runtime's own key files for nodes started without an installed identity.
> Either way the keys are wrapped with your passphrase when `ZERO_KEY_PASSPHRASE` is set.

Every node maintains four independent keypairs stored in `~/.zero_protocol/`:

1. **`node_<port>.key`**: Ed25519 Signing Key (32-byte secret seed).
2. **`node_<port>_mldsa65.key`**: ML-DSA-65 PQ Signing Key (FIPS 204, 32-byte seed / 1952-byte public key).
3. **`node_<port>_x25519.key`**: X25519 Diffie-Hellman Keypair (`<pub_hex>:<priv_hex>`).
4. **`node_<port>_mlkem768.key`**: ML-KEM-768 PQ KEM Keypair (FIPS 203, 1184-byte encapsulation key).

### 6.2 Key Protection at Rest (`key_protect` / Argon2id)

Keys are protected at rest via RFC 9106 Argon2id:

```
┌─────────────────────────────────────────────────────────────────────────┐
│ Encrypted Key Blob Structure (Minimum 61 Bytes)                         │
├──────────────┬──────────────┬──────────────┬──────────────┬─────────────┤
│ Magic (4B)   │ Method (1B)  │ Salt (16B)   │ Nonce (24B)  │ Ciphertext  │
│ 0x5A504B50   │ 0x02 Argon2id│ Random Salt  │ XChaCha Nonce│ + Poly1305  │
└──────────────┴──────────────┴──────────────┴──────────────┴─────────────┘
```

To enable passphrase encryption:
```bash
# Add passphrase to environment file
echo 'ZERO_KEY_PASSPHRASE="your_long_random_passphrase"' | sudo tee -a /etc/zero_protocol/env
sudo chmod 600 /etc/zero_protocol/env
sudo systemctl restart zero-mix
```

---

## 7. Directory Authority Registration & Consensus Lifecycle

When a node starts:

```
                      ┌─────────────────────────────────┐
                      │    1. Local Self-Validation     │
                      │  Verify Keys, Port Bind, Epoch  │
                      └────────────────┬────────────────┘
                                       │
                                       ▼
                      ┌─────────────────────────────────┐
                      │   2. Generate Node Descriptor   │
                      │  ML-DSA-65 + Ed25519 Signatures │
                      └────────────────┬────────────────┘
                                       │
                                       ▼
                      ┌─────────────────────────────────┐
                      │ 3. Publish NodeAd to DirAuths   │
                      │ HTTPS / DHT / In-Network Gossip │
                      └────────────────┬────────────────┘
                                       │
                                       ▼
                      ┌─────────────────────────────────┐
                      │   4. 72-Hour Probation Period   │
                      │  DirAuth Active Bandwidth Probe │
                      └────────────────┬────────────────┘
                                       │
                                       ▼
                      ┌─────────────────────────────────┐
                      │ 5. Full Consensus Inclusion     │
                      │ Eligible for L1-L3 Circuit Path │
                      └─────────────────────────────────┘
```

> **How this maps to enrollment (ADR 0041).** Steps 1-2 happen at `zero node enroll init`.
> Step 3 (publishing to the authority) happens at `zero node enroll activate`, and only with
> a valid one-time access code. Step 5 is what `zero node enroll status` reports as `ACTIVE`,
> and only after it verifies the signed consensus itself. The probation period in step 4 is a
> protocol design target; enrollment status reports only what the verified consensus says.

### Checking Node Registration Status:

```bash
# Enrollment progress and whether you are in the verified consensus
zero node enroll status
```

The older checks below still exist:

```bash
# Run local registration check
zero node register

# Query in-network consensus status for this node
zero daemon --status
```

---

## 8. Observability, Prometheus Monitoring & Health Checks

### 8.1 In-Process Prometheus Endpoint

When started with `--monitor-port 9100`, the node exposes metrics at `http://127.0.0.1:9100/metrics`:

```bash
curl -s http://127.0.0.1:9100/metrics
```

Example output:
```prometheus
# HELP zero_mix_packets_received_total Total packets received at mix socket
# TYPE zero_mix_packets_received_total counter
zero_mix_packets_received_total 1845920

# HELP zero_mix_packets_flushed_total Total packets shuffled and forwarded
# TYPE zero_mix_packets_flushed_total counter
zero_mix_packets_flushed_total 1845890

# HELP zero_mix_queue_depth Current packets held in Poisson delay queue
# TYPE zero_mix_queue_depth gauge
zero_mix_queue_depth 34

# HELP zero_mix_poisson_mean_delay_ms Mean delay observed over last 60s
# TYPE zero_mix_poisson_mean_delay_ms gauge
zero_mix_poisson_mean_delay_ms 39.84

# HELP zero_relay_bytes_transferred_total Total bytes processed
# TYPE zero_relay_bytes_transferred_total counter
zero_relay_bytes_transferred_total 2436614400
```

### 8.2 Prometheus Scraping Configuration

Add to your central Prometheus configuration (`prometheus.yml`):

```yaml
scrape_configs:
  - job_name: "zero_mix_nodes"
    scrape_interval: 15s
    static_configs:
      - targets: ["127.0.0.1:9100"]
        labels:
          role: "mix"
          node_id: "mix-hetzner-01"
```

---

## 9. Multi-Node Deployment & Upgrades (`deploy_nodes.sh`)

For operating multiple VPS nodes (e.g. Guard, Mix 1, Mix 2, Exit), use the automated deployment tool `deploy_nodes.sh`:

```bash
# 1. Edit the node manifest in deploy_nodes.sh
# Format: "IP:SERVICE_NAME:PORT"
NODES=(
  "204.168.195.49:zero-exit:9004"
  "204.168.174.147:zero-mix2:9003"
  "204.168.177.167:zero-mix1:9002"
  "89.167.84.13:zero-guard:9001"
)

# 2. Build the latest release binary locally
cargo build --release

# 3. Execute zero-downtime rolling upgrade across the cluster
./deploy_nodes.sh
```

---

## 10. Troubleshooting, Diagnostics & Recovery

### 10.1 Diagnostic Commands

```bash
# Check if the UDP port is actively listening
sudo ss -ulnp | grep 9003

# Inspect real-time logs
sudo journalctl -u zero-mix -f -n 50

# Run automated node health diagnostic
zero doctor

# Verify network connectivity & pluggable transport self-test
zero transport
```

### 10.2 Common Issues & Resolutions

| Symptom | Probable Cause | Action |
| :--- | :--- | :--- |
| `Failed to bind 0.0.0.0:9003: Address already in use` | Another process is holding UDP port 9003 | Run `sudo lsof -i UDP:9003` and terminate the conflicting process. |
| `FATAL: Ed25519 key decryption failed` | Missing or incorrect `ZERO_KEY_PASSPHRASE` | Check `/etc/zero_protocol/env` and verify passphrase matches key creation. |
| `WARNING: port not listening!` | Systemd service failed during startup | Inspect `journalctl -u zero-mix -e` for syntax or permission errors. |
| Packets arriving but queue not flushing | System clock skew or corrupted timer loop | Ensure `systemd-timesyncd` or `chrony` is active: `sudo timedatectl status`. |
| Dropped UDP packets under heavy load | Kernel socket buffers too small | Re-apply `sysctl` settings from Section 5.4. |

### 10.3 Enrollment problems

| Symptom | Probable cause | Action |
|---|---|---|
| `enroll init` says the roots fingerprint does not match | The profile file was changed, or the fingerprint you were given is for a different profile | Ask the network operator to re-send the fingerprint over a separate channel. Do **not** override it |
| `--announce` rejected (for example `0.0.0.0`) | The announce address must be a public, routable `ip:port` | Use the server's public IP and the port you open in the firewall |
| `init` refuses the profile: cleartext `http://` submit URL | The code must never travel unencrypted to a remote host | The network operator must publish the Admin DA behind HTTPS (see the nginx example in §0.5) |
| `activate` says the code is expired, already used or does not match | Codes are short-lived, one-time and tied to one node | Ask the Admin to issue a new code for your request |
| `activate` refuses `--access-code` | Secrets are never accepted as arguments | Use `--access-code-stdin`, or `--access-code-file <path>` (file mode must be 600) |
| `status` shows `WAITING_FOR_CONSENSUS` for a long time | Publication takes up to about an hour; or the node is offline/unreachable | Check `systemctl status zero-<role>`, the firewall (UDP port), and that `--announce` is the public address |
| `status` shows `UNVERIFIABLE` | Directory unreachable, trust roots missing, or the list failed its signature check | Read the reason it prints; never treat this as active |
| Service restarts in a loop | No trust roots installed (no `dirauth_roots.toml`) | Run `zero node enroll init` with the network profile |
| `Permission denied` reading `node.toml` | You ran the command as a different user than the service | Run it as the service user, for example `sudo -H -u zero zero node enroll status` |
