# ADR 0015: Phase 7 Anonymous Credentials, Blind Signatures, and Offline Double-Spend Verification

## Status
Accepted

## Context & Threat Model (§6 / Architecture §6, §7.2, §16)

Zero Protocol v3.0 introduces a decentralized 50% revenue share economic layer for community-operated Guard, Mix, and Exit nodes (§16). Commercial monetization and network sustainability require verifying that a connected client session is paid for.

### The Fundamental Privacy Conflict
1. **The Guard Dilemma**: In an onion-routing and mixnet architecture, the Guard (entry relay) is the entity that directly observes the client's source IP address.
2. **The Pseudonym Trap**: If a client authenticates to the Guard using a traditional persistent API key, cryptographic account identity, public key, or centralized account token, that key acts as a permanent pseudonym linking every session across every network, IP address, and physical location the user ever connects from. This completely destroys the user's anonymity — creating a surveillance vector strictly worse than the IP address the protocol is designed to protect.
3. **Issuer-Guard Collusion Risk**: Even with temporary tokens, if the Token Issuer (payment processor / accounting authority) and the Guard collude, they must not be able to correlate a token redeemed at the Guard with the user who purchased it at the payment gateway.

---

## 1. Cryptographic Architecture: Blind RSA-2048 (RFC 9474)

Zero Protocol implements **Blind RSA-2048** (RFC 9474) for anonymous token issuance and offline verification.

```
   ┌─────────────────────────────────────────────────────────────────────────┐
   │ 1. Subscription Payment (Identified, HTTPS off-path)                    │
   │    User purchases subscription via payment processor.                   │
   └────────────────────────────────────┬────────────────────────────────────┘
                                        │
                                        ▼
   ┌─────────────────────────────────────────────────────────────────────────┐
   │ 2. Client-Side Blinding (Information-Theoretic Privacy)                 │
   │    Client generates random token message x = (epoch_id ‖ class ‖ nonce)  │
   │    Client blinds message with secret scalar r: x_blind = x · r^e mod N  │
   └────────────────────────────────────┬────────────────────────────────────┘
                                        │
                                        ▼
   ┌─────────────────────────────────────────────────────────────────────────┐
   │ 3. Blind Signing by Token Issuer (Off-Path Authority)                   │
   │    Issuer signs blinded message without seeing x:                       │
   │    s_blind = (x_blind)^d mod N                                          │
   └────────────────────────────────────┬────────────────────────────────────┘
                                        │
                                        ▼
   ┌─────────────────────────────────────────────────────────────────────────┐
   │ 4. Client Unblinding & Token Vault                                      │
   │    Client removes blinding factor: s = s_blind · r^(-1) mod N           │
   │    Yields valid unblinded signature pair (x, s) satisfying s^e = x mod N│
   │    Stored in local token vault (500 tokens / billing cycle).            │
   └────────────────────────────────────┬────────────────────────────────────┘
                                        │
                                        ▼
   ┌─────────────────────────────────────────────────────────────────────────┐
   │ 5. Link Handshake Redemption (§7.2 Client ↔ Guard)                      │
   │    Client spends ONE unblinded token (x, s) in link handshake.          │
   └────────────────────────────────────┬────────────────────────────────────┘
                                        │
                                        ▼
   ┌─────────────────────────────────────────────────────────────────────────┐
   │ 6. Offline Verification & Double-Spend Check (Local to Guard)           │
   │    a) Verify RSA signature s^e ≡ x (mod N) with Issuer Public Key.      │
   │    b) Verify epoch_id is currently active (within 30-day window).       │
   │    c) Check nonce in local Bloom filter / Spent Set. Reject if seen.    │
   │    d) Admit session without contacting Issuer or external network.      │
   └─────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Mathematical Formulation & Cryptographic Primitives

### 2.1 Key Parameters & Algebra
- **Issuer Public Key**: $(N, e)$ where $N$ is a 2048-bit RSA modulus and $e = 65537$. Published in directory consensus or signed authority certificates.
- **Issuer Private Key**: $d \equiv e^{-1} \pmod{\phi(N)}$.
- **Blinding Factor**: Random $r \in \mathbb{Z}_N^*$ such that $\gcd(r, N) = 1$.

### 2.2 Token Structure & Wire Encoding ($1320\text{-byte}$ Context)
A raw unblinded token message $x$ is defined as:

$$x = \text{Hash}_{\text{token}}(\text{DomainPrefix} \mathbin{\Vert} \text{EpochID} \mathbin{\Vert} \text{TierClass} \mathbin{\Vert} \text{Nonce})$$

Where:
- $\text{DomainPrefix}$: `0x5A50335F544F4B454E` (ASCII: `"ZP3_TOKEN"`).
- $\text{EpochID}$: 4-byte big-endian Unix timestamp corresponding to the 30-day epoch start.
- $\text{TierClass}$: 1-byte coarse access tier:
  - `0x01`: Standard Access Tier (Default).
  - `0x02`: High-Capacity / Priority Access Tier.
- $\text{Nonce}$: 16-byte cryptographically secure random scalar (uniqueness serial for double-spend detection).

### 2.3 Blinding and Unblinding Equations
1. **Blinding**:
   $$m = \text{PSS-Encode}(x)$$
   $$\tilde{m} = m \cdot r^e \pmod{N}$$
2. **Blind Signing**:
   $$\tilde{s} = \tilde{m}^d \equiv (m \cdot r^e)^d \equiv m^d \cdot r^{e \cdot d} \equiv m^d \cdot r \pmod{N}$$
3. **Unblinding**:
   $$s = \tilde{s} \cdot r^{-1} \equiv (m^d \cdot r) \cdot r^{-1} \equiv m^d \pmod{N}$$
4. **Verification**:
   $$s^e \equiv (m^d)^e \equiv m \pmod{N}$$

---

## 3. Privacy & Anti-Correlation Invariants

| Invariant | Specification | Security Justification |
| :--- | :--- | :--- |
| **Information-Theoretic Blinding** | $r$ is chosen uniformly at random from $\mathbb{Z}_N^*$. | The blinded request $\tilde{m}$ is statistically independent of $m$. Even an all-powerful Issuer cannot link $\tilde{m}$ to $(m, s)$. |
| **Strict Coarse Attributes** | Exactly 1 class byte (`TierClass`). No fine-grained attributes. | Fine-grained attributes (e.g., bandwidth limits, location flags, user IDs) slice the anonymity set into tiny deanonymizable buckets. |
| **Offline Verification** | Guard verifies signature locally with Issuer Public Key $(N, e)$. | Eliminates real-time verification queries to the Issuer, preventing timing-correlation side-channels. |
| **Epoch-Scoped Double-Spend** | Tokens expire after 30 days (`EPOCH_DURATION_SECS = 2,592,000`). | Allows Guards to safely prune spent-token Bloom filters at epoch boundaries without memory explosion. |
| **Universal Free-Tier Token Requirement** | Free/unpaid users MUST present an anonymous token obtained via CAPTCHA/PoW. | Prevents "has no credential" from becoming an identifying binary attribute at the Guard. |

---

## 4. Handshake Integration: Link vs. Circuit Handshake (§7.1 & §7.2)

To maintain strict least-privilege security:

```
┌────────────────────────────────────────────────────────────────────────────┐
│ 1. Link Handshake (Client ↔ Guard ONLY): Carries Anonymous Credential      │
│    C → G : version ‖ suite ‖ caps ‖ C_pk ‖ C_mlkem ‖ unblinded_token       │
│    G → C : version ‖ suite ‖ caps ‖ G_pk ‖ G_mlkem ‖ auth_tag ‖ token_ack  │
└────────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ 2. Circuit Handshakes (Client ↔ Mix 1, Mix 2, Exit): NO CREDENTIALS       │
│    • CREATE / EXTEND cells never carry tokens or billing identifiers.     │
│    • Mix and Exit nodes only forward encrypted Sphinx cells.               │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## 5. Detailed Implementation Steps & Dead Code Elimination

### Step 1: Core Anonymous Credential Subsystem (`src/credentials.rs`)
- **What We Are Trying to Do**:
  Build the foundational Blind RSA-2048 anonymous credential and token verification engine.
- **What We Are Achieving**:
  Client-side blinding/unblinding, token message serialization, signature verification, and batch token vault management.
- **What We Are Building**:
  - `AnonymousToken`: Wire representation of $(x, s)$ token credential.
  - `BlindTokenRequest`: Blinding engine generating $(r, \tilde{m})$.
  - `TokenIssuerKey`: Public/Private keypair for issuer signing and public verification.
  - `TokenVault`: Client-side persistent pool of unspent tokens (500 tokens/epoch).
- **Dead Code & Migration**:
  Deprecate plaintext admission tokens in `src/admission.rs`.

---

### Step 2: Epoch-Scoped Double-Spend Tracker (`src/double_spend.rs`)
- **What We Are Trying to Do**:
  Implement high-speed, constant-time double-spend detection for Guard nodes.
- **What We Are Achieving**:
  Memory-bounded spent-nonce registry using combined Bloom filter and fast hash set with automatic 30-day epoch rollover and pruning.
- **What We Are Building**:
  - `DoubleSpendRegistry`: Epoch-indexed spent nonce store.
  - `EpochManager`: Tracks active, grace, and expired epochs.
- **Dead Code & Migration**:
  Remove unbounded memory collections in legacy verification shims.

---

### Step 3: Link Handshake Protocol & Guard Enforcement (`src/link_handshake.rs` / `src/daemon.rs`)
- **What We Are Trying to Do**:
  Wire token presentation into the Client $\to$ Guard link handshake.
- **What We Are Achieving**:
  Guards verify the RSA signature and double-spend registry before admitting any session; reject spent or forged tokens with fail-closed errors.
- **What We Are Building**:
  - Link handshake credential validator in `daemon.rs`.
  - Client link handshake credential attacher in `client.rs`.
- **Dead Code & Migration**:
  Eliminate unauthenticated link admission bypasses.

---

### Step 4: Verification, Deterministic Test Vectors & Inventory
- **What We Are Trying to Do**:
  Verify the entire cryptographic and anti-correlation pipeline with rigorous unit tests and deterministic JSON test vectors.
- **What We Are Achieving**:
  100% test coverage for blinding/unblinding correctness, signature verification, double-spend rejection, epoch expiration, and free-tier token validation.
- **What We Are Building**:
  - `tests/phase7_anonymous_credentials_tests.rs`: Comprehensive test suite.
  - `tests/phase7_anonymous_credentials_vectors.json`: Deterministic test vectors.
  - `PHASE_7_MIGRATION_AND_DEAD_CODE.md`: Migration log.
- **Dead Code & Migration**:
  Verify complete retirement of legacy admission tokens.

---

## 6. Status Update — Retirement (2026-08-27)

**Status: Accepted — RETIRED**

This status update records a governance decision reached after Zero
Protocol selected and implemented B′ as its payments architecture. It does
not alter §§0–5 above, which remain the unedited historical record of the
original design and rationale (repository ADR convention is append-only).

**Reason for retirement:**
- B′ (Zero Protocol's selected payments architecture) uses self-derived,
  per-Guard credentials — a root secret combined with each Guard's own
  fingerprint via the existing HKDF, per Guard, with no issuer — rather
  than an issuer-signed anonymous token. It was designed specifically so
  that no issuer, blind-signature step, or offline credential-redemption
  gate is required anywhere in the protocol.
- V3's actual Client→Guard authentication is the real V3 handshake
  (`handshake_engine.rs` / `handshake_runtime.rs`), authenticated by each
  party's long-term Ed25519/ML-DSA-65 identity keys — not an anonymous
  access token presented at a separate link handshake. `link_handshake.rs`
  (§4 above) was never wired into it.
- A completed primitive-reuse evaluation found nothing in the
  implementation worth extracting: the blind-RSA protocol steps, issuer
  verification, and tier logic (`src/credentials.rs`) are all tied to the
  now-unneeded issuer model; the epoch-scoped double-spend tracker
  (`src/double_spend.rs`) duplicates functionality B′'s own nullifier
  registry (`payments_bprime::retention`) already provides; and the
  underlying `U2048` big-integer engine has both a demonstrated
  correctness bug (fails its own `test_u2048_mod_exp_and_inv` unit test)
  and an unaudited timing side-channel (data-dependent branching on secret
  exponent/multiplier bits in `exp_mod`/`mul_mod`).

**Cross-references:**
- Current B′ Payments ADR: `docs/migration/PAYMENTS_FINAL_ADR.md`
  (Rev 2), §15 "Repository code status" and §17 "Implementation gate."
- Legacy retirement decision record: this dead-code audit / primitive-reuse
  evaluation / governance-decision sequence, summarized in
  `docs/migration/PAYMENTS_FINAL_ADR.md` §15.
- Replacement / current authentication model: the live V3 handshake
  (`src/handshake_engine.rs`, `src/handshake_runtime.rs`) for Client↔Guard
  authentication; `document/decisions/0027-bprime-increment-closure-wire-messages.md`
  §4 for B′'s own per-Guard credential derivation (no issuer).

**Code status:** `src/credentials.rs`, `src/double_spend.rs`, and
`src/link_handshake.rs` remain present in the repository unchanged — this
update is a governance/documentation decision only. Source deletion is a
separate, not-yet-authorized implementation task; see
`docs/migration/PAYMENTS_FINAL_ADR.md` §15/§18 for the outstanding
sign-off it depends on.
