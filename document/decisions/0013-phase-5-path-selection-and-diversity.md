# ADR 0013: Phase 5 Path Selection, Diversity Enforcement, and Guard Management

## Status
Accepted

## Context
Zero Protocol v3.0 requires an uncompromising, mathematically verifiable path selection and diversity enforcement engine to protect anonymity circuits against active network-level adversaries, AS-level surveillance, ISP collusion, and Sybil clustering attacks.

In legacy versions, path selection relied on ad-hoc heuristic selection, partial family checks, and unprotected single-hop/ad-hoc rotation, leaving circuits vulnerable to:
1. **AS & Subnet Collusion**: Hops residing in the same IPv4 `/16` or IPv6 `/32` prefix, or controlled by the same Autonomous System (AS) / hosting provider.
2. **End-to-End Correlation (Guard-Exit Collusion)**: An adversary observing both ingress and egress points when Guard and Exit share geographic borders or AS routing domains.
3. **Linear Stake Sybil Domination**: Wealthy adversaries gaining overwhelming circuit selection probability via linear stake accumulation.
4. **Guard Churn / Fingerprinting**: Unmanaged guard switching enabling adversary-controlled guards to eventually intercept client sessions.

---

## Specification: Mathematical Weighting & 4-Node Path Architecture

### 1. Mathematical Weighting Formulation
Each candidate node $r$ in the consensus directory is assigned a composite selection weight $W(r)$ for candidate pool sampling:

$$W(r) = \max\Big(1, \;\text{round}\big(100 \times F_{\text{rep}}(r) \times F_{\text{bw}}(r) \times F_{\text{stake}}(r) \times F_{\text{pos}}(r, \text{role})\big)\Big)$$

```
                                    ┌────────────────────────┐
                                    │ Consensus Directory    │
                                    └───────────┬────────────┘
                                                │
                 ┌──────────────────────────────┼──────────────────────────────┐
                 ▼                              ▼                              ▼
     ┌──────────────────────┐       ┌──────────────────────┐       ┌──────────────────────┐
     │ Reputation Factor    │       │ Bandwidth Factor     │       │ Stake Factor         │
     │      F_rep(r)        │       │      F_bw(r)         │       │      F_stake(r)      │
     │                      │       │                      │       │                      │
     │ 0.0 if Rep < 10      │       │ clamp(BW / 1000,     │       │ min(1.0,             │
     │ 0.1..1.0 if 10..75   │       │       0.05, 1.0)     │       │     sqrt(S / S_min)) │
     │ 1.0 if Rep >= 75     │       │                      │       │                      │
     └──────────┬───────────┘       └──────────┬───────────┘       └──────────┬───────────┘
                │                              │                              │
                └──────────────────────────────┼──────────────────────────────┘
                                               │
                                               ▼
                                 ┌───────────────────────────┐
                                 │ Composite Weight W(r)     │
                                 │ W(r) = 100·F_rep·F_bw·... │
                                 └─────────────┬─────────────┘
                                               │
                                               ▼
                                 ┌───────────────────────────┐
                                 │ Cumulative Distribution   │
                                 │ Weighted Roulette Sampling│
                                 └───────────────────────────┘
```

#### 1.1 Reputation Factor ($F_{\text{rep}}$)
$$F_{\text{rep}}(\text{rep}) = \begin{cases} 
0.0 & \text{if } \text{rep} < 10 \quad (\text{quarantine}) \\
0.10 + 0.90 \times \left(\frac{\text{rep} - 10}{65}\right) & \text{if } 10 \le \text{rep} < 75 \\
1.0 & \text{if } \text{rep} \ge 75 
\end{cases}$$

#### 1.2 Bandwidth Capacity Factor ($F_{\text{bw}}$)
$$F_{\text{bw}}(\text{bw}) = \text{clamp}\left(\frac{\text{bw}_{\text{measured}}}{1000}, \; 0.05, \; 1.0\right)$$

#### 1.3 Sublinear Stake Factor ($F_{\text{stake}}$)
$$F_{\text{stake}}(s, \text{role}) = \min\left(1.0, \;\sqrt{\frac{s}{S_{\text{min}}(\text{role})}}\right)$$
Where $S_{\text{min}}(\text{Guard}) = 1000$, $S_{\text{min}}(\text{Exit}) = 750$, and $S_{\text{min}}(\text{Mix}) = 500$.

---

### 2. Mandatory 5-Point Diversity Constraints

For any selected circuit $C = (H_1, H_2, H_3, H_4)$ representing $(\text{Guard}, \text{Mix}_1, \text{Mix}_2, \text{Exit})$, every distinct pair $(H_i, H_j)$ where $i \neq j$ MUST satisfy all 5 predicates:

```
  ┌──────────────┐         ┌──────────────┐         ┌──────────────┐         ┌──────────────┐
  │  H1: Guard   │ ◄─────► │  H2: Mix 1   │ ◄─────► │  H3: Mix 2   │ ◄─────► │   H4: Exit   │
  └──────┬───────┘         └──────┬───────┘         └──────┬───────┘         └──────┬───────┘
         │                        │                        │                        │
         └────────────────────────┴───────────┬────────────┴────────────────────────┘
                                              │
                       Pairwise Mutual Exclusion (All Pairs):
                       1. Fingerprint_i  ≠ Fingerprint_j
                       2. Family_i       ∩ Family_j = ∅
                       3. IPv4 /16       ≠ IPv4 /16  (IPv6 /32 ≠ IPv6 /32)
                       4. AS_Number_i    ≠ AS_Number_j
                       5. Provider_i     ≠ Provider_j
                                              │
                       Special Guard-Exit Boundary:
                       - Country(Guard)  ≠ Country(Exit)
                       - AS(Guard, Exit) ≠ AS(Client)
```

1. **Fingerprint**: $\text{fp}_i \neq \text{fp}_j$.
2. **Operator Family**: $\text{family}_i \cap \text{family}_j = \emptyset$ (evaluating declared families and DirAuth-detected sibling keys).
3. **Network Prefix**:
   - IPv4: $\text{ip}_i \pmod{2^{16}} \neq \text{ip}_j \pmod{2^{16}}$ (no two hops in the same `/16`).
   - IPv6: $\text{ip}_i \pmod{2^{32}} \neq \text{ip}_j \pmod{2^{32}}$ (no two hops in the same `/32`).
4. **Autonomous System (AS)**: $\text{asn}_i \neq \text{asn}_j$ (sourced from consensus `network_attribution`).
5. **Hosting Provider**: $\text{provider}_i \neq \text{provider}_j$ (sourced from consensus `network_attribution`).

#### Special Guard-Exit Domain Separation
- **Country Isolation**: $\text{country}_{\text{guard}} \neq \text{country}_{\text{exit}}$.
- **Client AS Isolation**: $\text{asn}_{\text{guard}} \neq \text{asn}_{\text{client}}$ and $\text{asn}_{\text{exit}} \neq \text{asn}_{\text{client}}$ (when client ASN is known).

---

### 3. Strict Fail-Closed Rule
If a client cannot construct a path meeting 100% of the diversity and guard constraints from the current validated consensus, **path construction must fail immediately**. No fallback, heuristic relaxation, or degraded security mode is permitted.

---

### 4. 4-Node Path Construction Algorithm

```
Algorithm: SelectCircuitPath(Profile, Directory, GuardSet, RepStore, ClientASN)
Input:
  Profile: L3HighPrivacy (4 hops: Guard -> Mix 1 -> Mix 2 -> Exit)
  Directory: { Guards, Relays, Mixes, Exits }
  GuardSet: Pinned persistent client guards
  RepStore: Local reputation database
  ClientASN: Optional u32

Output:
  Vector of 4 HopInfo objects or PathSelectionError

Steps:
1. GUARD SELECTION (H1):
   - Query GuardSet.connection_order(now)
   - Select primary active guard H1 satisfying rep >= 25 and online status
   - If GuardSet empty, sample H1 from Directory.Guards weighted by W(g)
   - Initialize Chosen = [H1]

2. MIX 1 SELECTION (H2):
   - Pool_2 = { m ∈ (Directory.Relays ∪ Directory.Mixes) | 
                 m.online ∧ DiversityCheck(m, Chosen) == OK }
   - If Pool_2 is empty -> RETURN Error(DiversityExhaustion("Mix1"))
   - Sample H2 from Pool_2 weighted by W(m)
   - Chosen.append(H2)

3. MIX 2 SELECTION (H3):
   - Pool_3 = { m ∈ (Directory.Mixes ∪ Directory.Relays) | 
                 m.online ∧ DiversityCheck(m, Chosen) == OK }
   - If Pool_3 is empty -> RETURN Error(DiversityExhaustion("Mix2"))
   - Sample H3 from Pool_3 weighted by W(m)
   - Chosen.append(H3)

4. EXIT SELECTION (H4):
   - Pool_4 = { e ∈ Directory.Exits | 
                 e.online ∧ 
                 DiversityCheck(e, Chosen) == OK ∧
                 GuardExitIsolation(H1, e, ClientASN) == OK }
   - If Pool_4 is empty -> RETURN Error(DiversityExhaustion("Exit"))
   - Sample H4 from Pool_4 weighted by W(e)
   - Chosen.append(H4)

5. VERIFICATION & RETURN:
   - Assert length(Chosen) == 4
   - Convert Chosen to Vec<HopInfo> with ML-KEM-768 and X25519 public keys
   - RETURN Ok(Hops)
```

---

### 5. Persistent Guard Management
- Clients maintain a persistent state file `~/.zero/guards.json` storing a guard set of up to 4 mutual-diversity relays (1 Active Primary, 1 Warm Standby, 2 Secondary Fallbacks).
- Guard lifetime is consensus-parameterized ($30 \dots 120$ days, default 60 days).
- **Eviction Triggers**:
  - Unreachable consecutively for $> 3\text{ hours}$.
  - Dropped from network consensus or marked suspended.
  - Reputation score drops below 25.
  - Explicit revocation or key rotation in network consensus.

---

## Consequences

### Positive
- Formal mathematical guarantee against AS-level, hosting-level, and prefix-level correlation attacks.
- Sublinear stake curves make Sybil attack costs scale quadratically ($O(N^2)$).
- Persistent, pinned guards drastically reduce the probability of client deanonymization over long durations.

### Negative / Trade-offs
- Small consensus networks with few distinct ASNs or hosting providers may fail to build circuits if diversity criteria are violated. This is the desired fail-closed behavior.
