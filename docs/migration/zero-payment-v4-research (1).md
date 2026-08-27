# Zero Protocol — Anonymous Payment Architecture: Research, Attack, Invention

Prepared as a clean-sheet exercise. Prior Zero designs are treated as one candidate among several, not as a baseline.

---

## 1. WHAT WE ARE DOING WRONG

Ten fundamental weaknesses in conventional anonymous-payment designs — including the one Zero is currently building.

**1. Optimizing the credential layer while the network layer leaks everything.**
Blind signatures give perfect cryptographic unlinkability, and then the Guard reads the client's IP address off the socket. An adversary running Guards links your sessions trivially, forever, regardless of your credential scheme. Almost every anonymous-payment design in this space spends its complexity budget on the layer that was already fine.

**2. A single issuer.** Privacy Pass, Cashu, and most token deployments have exactly one entity minting credentials. That entity can serve a unique key to one user (split view), tag credentials with distinguishing metadata, over-issue silently, and correlate issuance timing. Fedimint and Coconut solved this years ago with threshold issuance; most designs still don't adopt it because a single issuer is easier to operate.

**3. Bearer credentials.** Chaumian e-cash is bearer by construction: whoever holds the bytes spends them. This means malware theft, and — more urgently — a malicious verifier who receives your token can spend it elsewhere. The device-binding literature (EUDI wallet work, BBS# secure splitting) has solved binding-without-linkability, but e-cash-derived designs rarely import it.

**4. Treating anonymity-set fragmentation as an afterthought.** Key rotation, subscription tiers, regions, client versions, and protocol extensions each partition users into smaller sets. A design can be flawless and still leave you anonymous among 40 people. Issuer-hiding credentials now exist specifically to stop key rotation from fragmenting the set; nobody deploys them.

**5. Choosing privately-verifiable primitives for publicly-verified deployments.** VOPRF-based Privacy Pass and ARC are keyed-verification: the verifier needs the issuer's secret. Fine for one origin, fatal for 10,000 untrusted Guards. This is the single most common primitive-selection error in this problem space.

**6. Confusing double-spend *detection* with *prevention*.** Offline e-cash detects double-spending after the fact and reveals the cheater's identity. That is only useful if you can punish the identified party. Zero cannot: its users are anonymous by design and its "penalty" would be cancelling a subscription that was probably paid in cash.

**7. Assuming an enforcement lever exists.** Anonymity removes punishment from the toolkit. Any design whose safety argument ends in "and then we ban them" is broken. The correct pattern is to make cheating *self-limiting* — bounded gain, or gain that costs more than it returns — not punishable.

**8. Using device attestation at redemption.** App Attest key IDs and Play Integrity tokens are per-install and persistent. Presenting them to a verifier converts your anti-fraud control into a tracking beacon. Attestation belongs where identity is already known.

**9. Ignoring inter-domain timing.** Payment settles at T. Credential issues at T+1s. Network use begins at T+2s. No cryptography in the world repairs that. Timing correlation between trust domains defeats more real deployments than cryptanalysis ever will.

**10. Promising unlinkability and revocation simultaneously.** These are mutually exclusive for a specific credential. A system that can revoke your token can recognize your token. Designs routinely claim both and quietly implement neither properly.

---

## 2. WHAT EXISTING TECHNOLOGY ALREADY SOLVES

Only components strong enough to build on. Everything here is published, reviewed, and in most cases deployed.

| Component | What it solves | Maturity |
|---|---|---|
| **RFC 9474 blind RSA** | Publicly verifiable anonymous tokens; blindness is information-theoretic | RFC, deployed (Apple PAT) |
| **Threshold blind BLS** (Fedimint) | Removes the single issuer — no guardian sees the token, none can forge alone, **and signatures stay publicly verifiable** | Deployed in production |
| **Coconut / zk-nym threshold credentials** (Nym) | Threshold-issued anonymous bandwidth credentials for a mixnet — Zero's exact problem | Deployed |
| **RFC 9576 Attester/Issuer/Origin split** | Standardized trust-domain separation with analyzed collusion properties | RFC |
| **Device-Bound Anonymous Credentials / secure splitting (BBS#)** | Hardware binding **without** exposing a persistent device identifier; SE holds a key share and emits only a PoP | Research→standardization (EUDI) |
| **Issuer-hiding credentials** | Key rotation without fragmenting the anonymity set | Active research (2024–2026) |
| **RLN (Rate-Limiting Nullifiers)** | Shamir-based quota enforcement where exceeding the limit reveals your own secret — self-punishing, no identity needed | Deployed |
| **OHTTP** | Hides client IP from the issuer during issuance | RFC, deployed |
| **Noise handshake** | Proof-of-possession with channel binding as a byproduct — no DPoP needed | Deployed everywhere |
| **Certificate Transparency model** | Detecting split-view key attacks, *if* gossip and consistency proofs are included | Mature |
| **Raft / BFT sharded state** | Linearizable spent-set with bounded coordination | Mature — with a caveat, below |

**Two warnings attached to this list.**

*Don't build blind signatures on Schnorr.* The ROS attack is polynomial-time against blind Schnorr under concurrent sessions — an adversary opening on the order of log(p) parallel signing sessions forges extra signatures. Blind RSA (one-more-RSA-inversion) and blind BLS are not affected. If anyone proposes a "lightweight EC blind signature," this is the question to ask.

*Sharded ledgers have a documented cross-shard replay attack class* (Chainspace/Byzcuit line of work). Any nullifier-sharding design must treat cross-shard coordination as a known-hostile area, not a routine engineering detail.

---

## 3. THREE ZERO ARCHITECTURES

### Architecture A — Practical

**Attacker model.** Malicious Guards (many), malicious clients, one compromised issuer node, passive network observers, mobile malware without root.
**Assumptions.** t-of-n issuance federation with at most t−1 corrupt; pairing-group hardness (BLS12-381); ≥1 honest replica per shard quorum; client device not rooted.

- **Credential:** threshold blind BLS, t-of-n federation (Fedimint's construction). Publicly verifiable, 48-byte signature, no single issuer sees a token or can forge one.
- **Binding:** one ephemeral X25519 key per voucher, public half committed inside the blinded message. Vault wrapped by StrongBox / Secure Enclave.
- **Redemption:** client presents voucher to Guard; Guard verifies pairing locally, then CAS to a nullifier shard.
- **Session:** Noise_IK with the voucher key as client static; 1-hour lease.

**Privacy:** payer↔redemption unlinkable; no single issuer can tag or track. **Fails against:** Guard IP correlation, Guard voucher-burning, Guard→shard timing correlation.
**Complexity:** low. This is roughly your current design with the issuer decentralized and the signature made 8× smaller.

---

### Architecture B — Maximum Privacy

**The structural change: the Guard never sees a credential.**

```
Client ──(over the mixnet, using its CURRENT session)──▶ Redemption Committee
            voucher + nullifier + fresh pk_session + chosen guard-set (16 guards)
                                    │
                                    ▼
                        threshold CAS on nullifier
                                    │
                                    ▼
        threshold-signed TICKET{pk_session, guard_set, expiry=+10min, tier}
                                    │
Client ──────────────────────────────┘
   │
   └──▶ any Guard in guard_set:  verify ticket (one pairing, ZERO state, ZERO network calls)
                                 Noise_IK with pk_session
                                 1-hour lease
```

**What this kills outright:**
- *Guard voucher-burning* — the Guard never holds a voucher, so it cannot burn one.
- *Guard→shard timing correlation* — the shard never talks to a Guard and never learns a Guard identity beyond a 16-member set.
- *Guard replay* — nothing replayable ever reaches the Guard.
- *Synchronous shard dependency at connect time* — ticket verification is a local pairing check. Connect latency drops to a handshake.
- *The Guard's view of the credential system* — it verifies one threshold signature and learns nothing else.

**Additions over A:**
- Device binding via **secure splitting**: the SE holds a *share* of the credential secret and emits only a Schnorr/ECDSA PoP. The device public key is never revealed to any verifier, and privacy survives even a subverted secure element (this is the DBAC result — hardware binding that does not require trusting the hardware for *privacy*, only for *non-transferability*).
- **Issuer-hiding presentation** so weekly key rotation stops fragmenting the anonymity set.
- Bootstrap: the first ticket of a cold start is fetched over OHTTP/Tor; every subsequent one rides the existing session.

**Failure modes.** Cold start depends on a bootstrap path (censorship target). The committee becomes a second issuance point — mitigated because the ticket is *threshold*-signed, so no single replica can tag it. Ticket double-use across two Guards in the same set yields at most 2× concurrency for one voucher; gossip within the 16-Guard set closes it cheaply.
**Cost.** Pairing operations on mobile (~1–3 ms, fine), ZK presentation if issuer-hiding is used (~10–50 ms, acceptable), and a genuinely more complex client.

---

### Architecture C — Experimental

**Offline-verifiable self-burning bearer rights.** Remove the redemption authority from the critical path entirely.

Each voucher carries a Shamir share structure over a batch seed `K`. Spending once, against a challenge derived deterministically from the Guard's identity, reveals one point on a line. Spending the *same* voucher at a *second* Guard reveals a second point — which reconstructs `K`. From `K`, anyone can derive the nullifiers of the user's **entire remaining batch** and burn them.

Double-spending therefore destroys your own subscription. No identity is revealed, no punishment infrastructure is needed, no synchronous check is required, and Guards can accept **offline**. This is RLN's mechanism (exceed your quota, expose your key) repointed from "reveal identity" to "forfeit your remaining balance."

**What is missing today:**

- *Primitive gap:* a construction where the revealed secret is a batch seed rather than a user identity, with a proof that a **malicious verifier cannot extract it**. A hostile Guard will try to obtain two distinct challenge responses for one voucher inside a single session, which reconstructs `K` without the user ever double-spending. Classical offline e-cash faces the same attack and defends with deterministically-derived merchant challenges; whether that defence holds when the verifier population is 10,000 anonymous, unvetted Guards is genuinely open.
- *Theorem needed:* one-more-unforgeability plus "seed-extraction resistance against an adaptively malicious verifier," in a model where the verifier chooses the challenge context.
- *Research vs engineering:* the Shamir layer is engineering; the adversarial-verifier extraction proof is research; the interaction with threshold issuance is research.
- *Prototype scope:* **testnet only, with no real revenue attached, until an external cryptographer has reviewed the extraction argument.** The failure mode is silent and total — an attack yields free service at scale with no signal.

**Second research gap, unrelated to C:** there is no mature standardized post-quantum blind signature. Lattice and isogeny blind signatures exist but several fall to parallel-ROS variants, and none is production-ready. Note that blind RSA's *blindness* is information-theoretic, so past user privacy is not retroactively breakable by a quantum adversary — only future forgery is at risk. Zero has a PQ **forgery** debt, not a PQ **privacy** debt.

---

## 4. THE MOST PROMISING ARCHITECTURE

**Architecture B, with A's primitive choices.** Concretely:

```
TRUST DOMAIN 1 — PAYMENT                 knows identity, knows nothing else
   fiat / crypto / Lightning / cash ──▶ eligibility record only
                     │
                     │  quantized slot, K-anonymity floor, ≥1 slot delay
                     ▼
TRUST DOMAIN 2 — ISSUANCE FEDERATION     knows identity, cannot link to use
   t-of-n guardians, threshold blind BLS
   client ──OHTTP──▶ blinded batch + attestation over batch commitment
   no single guardian sees a token; no single guardian can forge
                     │
                     │  vouchers only — attestation discarded here
                     ▼
TRUST DOMAIN 3 — REDEMPTION COMMITTEE    knows nothing about identity or Guard
   reached OVER THE MIXNET using the client's current session
   threshold CAS on nullifier  →  threshold-signed TICKET
   sees: a nullifier, a session key, a 16-Guard set. Never an IP, never a Guard.
                     │
                     ▼
TRUST DOMAIN 4 — GUARDS                  knows an IP, verifies one signature
   ticket verification = 1 pairing, no state, no network call
   Noise_IK, 1-hour lease
                     │
                     ▼
TRUST DOMAIN 5 — DIRECTORY AUTHORITIES   governance only
   federation membership · committee membership · covert probing · payouts
```

**Why this one.** It is the only option that removes the Guard — the least trustworthy, most numerous, most easily Sybilled component — from the credential path entirely, while keeping every primitive either deployed or standardized. It also makes the Guard's connect path *faster* than the current design, because there is no synchronous shard lookup at connect time.

### Answering Step 6 directly: can any single trust domain reconstruct the chain?

| Compromised domain | What it learns | What it cannot do |
|---|---|---|
| Payment provider | Who paid, when | Cannot see credentials, tickets, sessions, or usage |
| One issuance guardian | That an account requested a batch | Cannot see token contents, cannot forge, cannot tag (threshold) |
| Entire issuance federation | Who was issued, when, how many | Cannot link to redemption — blinding is information-theoretic |
| One committee replica | A nullifier, a session key, a 16-Guard set | Cannot sign a ticket alone, cannot see IP, cannot link to payer |
| Entire redemption committee | The global nullifier/ticket graph | Cannot link nullifiers to each other or to payers; cannot see IPs |
| One Guard | Your IP, your traffic timing, one ticket | Cannot see a voucher, cannot burn one, cannot replay, cannot learn who paid |
| **Colluding Guards** | **Your IP across sessions — this is the real leak** | Cannot learn payment identity |
| Directory authorities | Topology, payouts | Cannot issue, cannot redeem, cannot deanonymize |
| Compromised phone | The remaining voucher batch | Bounded by weekly batching; unrevocable — see §6 |
| Apple/Google attestation | That this device attested for Zero at time T | Nothing about usage — attestation never reaches a Guard |

No single domain reconstructs the chain. **Two domains do: any coalition of Guards, using IP addresses.** That is the honest answer, and it is not fixable by payment cryptography.

### Step 9: economics, resolved

The mixnet-mediated ticket solves the incentive problem that capacity-based payouts create.

- **Pay Guards per redeemed ticket.** Tickets are threshold-signed, single-use, and *unlinkable to any payer by construction* — so counting them per Guard reveals service delivered and nothing about users. This is the metric that was unavailable in the old design, where counting redemptions meant counting client volume.
- **Guards now have a direct incentive to verify**, which fixes the hole where capacity-paid Guards profit by serving everyone for free.
- **Sybil farming is unprofitable by construction:** an attacker buying subscriptions to farm rewards at its own Guards spends 100% of a ticket's price and recovers at most its share of the 50% relay pool. Keep payout-per-ticket strictly below marginal subscription revenue per ticket and the attack loses money at every scale.
- **Retain covert directory-authority probes** with invalid and expired tickets, and slash Guards that accept them.
- **Replace the 35% "reputation" weight** with a fully specified deterministic function of measurable inputs, or it becomes a governance capture surface.

---

## 5. WHAT IS ACTUALLY NOVEL

Stated conservatively, because the honest answer is "less than it looks."

**Already known and deployed — claim nothing here:**
- Blind-signature anonymous access tokens (Chaum 1982; Privacy Pass; Apple PAT).
- Threshold-issued anonymous credentials (Coconut; Fedimint threshold blind BLS; Nym zk-nyms).
- **Threshold-issued anonymous bandwidth credentials for a mixnet VPN — this is Nym's shipped product.** Zero is not first here and should not imply otherwise.
- Nullifier-based double-spend prevention (Zcash, Semaphore).
- Self-punishing quota via Shamir (RLN).
- Device-bound anonymous credentials via secure splitting (BBS#, EUDI work).
- Trust-domain separation with formal collusion analysis (RFC 9576).
- Relay-mediated token *issuance* (OHTTP in Privacy Pass deployments).

**New combination (not new cryptography):**
- Routing *redemption* — not issuance — through the protocol's own mixnet, so the verifier never touches the credential and the redemption authority never sees the verifier.
- Threshold-signed, guard-set-scoped session tickets as the only object a Guard ever handles.
- Using unlinkable ticket counts as the relay payment metric, which resolves the incentive-versus-privacy conflict in operator compensation.

I did not find this exact combination in the material I surveyed. **Treat that as weak evidence of novelty, not a claim.** The components are all prior art, the assembly may not be, and a proper literature review by someone who works in this field full-time would be needed before writing the word "novel" in any public document.

**Genuinely research-level:**
- Architecture C's malicious-verifier seed-extraction resistance.
- Practical post-quantum blind signatures.
- Issuer-hiding credentials at production scale.

---

## 6. SECURITY LIMITS — what this cannot protect against

Stated as properties, not percentages.

1. **Guards see client IP addresses.** Colluding Guards link your sessions. Structural to being an entry node. Mitigated only by guard selection, rotation, pinning, and diversity constraints — never by payment cryptography.
2. **Anonymity sets are bounded by the subscriber population.** Early in Zero's life, no construction compensates for a small user base.
3. **Anonymous credentials cannot be revoked.** A stolen vault is spendable until epoch end. Unlinkability and revocability are mutually exclusive; weekly batching bounds the damage but does not eliminate it.
4. **Hardware protects against exfiltration, not against privileged live code.** Root, jailbreak, or in-process RCE defeats the vault. StrongBox raises the cost from "copy a file" to "maintain execution on the device."
5. **A threshold-t coalition breaks the corresponding guarantee.** t colluding guardians forge credentials; t colluding committee replicas forge tickets. The security argument is an assumption about operator independence, which is an organizational property, not a mathematical one — and it is the assumption most likely to be false in practice.
6. **Payment-layer privacy is out of scope and is probably the weakest link.** On-chain payments are permanently linkable; Lightning leaks to routing nodes; cards are fully identified.
7. **A global passive adversary defeats the mixnet**, and therefore defeats mixnet-mediated redemption, by traffic analysis.
8. **PQ forgery risk on blind RSA / BLS.** Blindness survives; unforgeability does not.
9. **Attestation discloses to Apple and Google** that a device used Zero at a given time.
10. **Correctness of the sharded nullifier layer is a systems assumption, not a cryptographic one** — and the cross-shard replay literature shows this is where comparable systems have actually broken.

---

## 7. BUILD / DON'T BUILD

### Build now (standard cryptography, external audit before production but not before prototyping)
1. **Threshold blind BLS issuance federation** — replaces the single issuer, keeps public verifiability, 48-byte signatures. Follow Fedimint's construction rather than deriving your own.
2. **Per-voucher ephemeral keys committed inside the blinded message** — closes bearer-token theft and malicious-verifier replay.
3. **Mixnet-mediated redemption + threshold-signed, guard-set-scoped tickets** — the highest-value structural change available to you, and it uses infrastructure you already have.
4. **Hardware-wrapped vault, weekly batches, attestation at issuance only.**
5. **Key transparency with Guard-gossiped roots, consistency proofs, and a single-active-key rule.**
6. **Ticket-count-based relay payouts plus covert probing.**
7. **Sharded nullifier CAS** — but read the cross-shard replay literature first and use a mature consensus library.

### Requires formal cryptographic research before it is safe to design around
- Architecture C's self-burning offline vouchers (malicious-verifier extraction).
- Post-quantum blind signatures — monitor, do not implement a research construction.
- Issuer-hiding presentation — promising and directly relevant to your key-rotation problem, but the security models are actively being revised (2026 work explicitly argues that earlier honest-issuer models were inadequate for real deployments). Track it; don't ship it yet.

### Never implement without external audit
- Any threshold signing scheme — DKG and share-refresh are where these fail.
- Any custom blind signature. If someone proposes an EC blind signature, ask about ROS.
- The nullifier sharding and cross-shard coordination layer.
- The secure-splitting device binding, if you adopt it — the whole point is that privacy survives a subverted secure element, and that argument is easy to break in implementation.
- Anything in Architecture C, ever, on mainnet.

### Do not build
- A single central redemption server or payment database, in any form, for any reason.
- Per-request device attestation.
- Revocation of anonymous credentials — it cannot work; use short expiry instead.
- DPoP on the mobile path. Fold proof-of-possession into the Noise handshake.
- Your own consensus.

---

## Closing

The strongest available answer to your framing question is: **yes for four of the five trust domains, no for the fifth.** Payment, issuance, redemption, and governance can be separated so that no single compromise reconstructs the user, using only deployed or standardized cryptography. The Guard cannot be separated from the user's IP address, because being the entry point *is* seeing the IP address.

That means the highest-leverage privacy work remaining for Zero is not in the payment system at all. It is in guard selection, guard rotation, family and AS diversity, and bridge design — the routing work you have already been doing. The payment architecture's job is to avoid *adding* a linkability channel on top of that. Architecture B does that job about as well as current cryptography allows.
