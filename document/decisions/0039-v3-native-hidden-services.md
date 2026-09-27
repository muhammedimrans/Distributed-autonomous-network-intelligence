# 0039 — V3-native hidden services: INTRO and RENDEZVOUS control on the V3 data plane

**Date:** 2026-09-26
**Status:** Accepted (decided under the project owner's delegation, 2026-09-26; settles D-A1)
**Spec sections added:** `spec/wire.md` §5.11 (INTRO control), §5.12 (RENDEZVOUS control and the rendezvous splice)
**Vectors:** `spec/vectors/hs_control.json` (generator `tools/gen-hs-control-vectors.py`)
**Progress items:** P4-1 (this ADR + spec); implemented by P4-2..P4-7

## Problem

Hidden services are the one remaining data plane on the classical/Sphinx
mechanism. `hs_circuit::build_hs_circuit` handshakes each hop directly with
classical `MSG_HANDSHAKE_PQ`, carries `packet::HsMessage` over
`MSG_CELL`/`MSG_RELAY` with `crypto::onion_encrypt`/`onion_decrypt`, and
authenticates replies with a `hs_crypto` BLAKE2b MAC (`MSG_SPHINX_REPLY`).
It never builds a telescoped V3 circuit, never consults `require_v3`, and
was never validated end-to-end. Deleting the classical plane (P3-4..P3-11,
and `sphinx.rs` per P3-7 / ADR 0036) is blocked until hidden services stop
depending on it.

`spec/wire.md` §5 registers `INTRO` (`0x0D`) and `RENDEZVOUS` (`0x0E`) but
defines no payloads, so nothing can be implemented under CLAUDE.md rule 1.

The address format, descriptor, blinding, HSDir placement, vanguard
topology and intro-point DoS defences (architecture §13.1–13.5) are frozen
and are **not** changed here — this ADR replaces only the *transport*: the
circuits the control messages ride and the cells that carry them.

## Decisions

### 1. HS control rides V3 DATA cells; the registered types are not sent

Every HS control message travels as an ordinary forward V3 DATA cell
(`packet_type = 0x03`), onion-layered for its whole circuit exactly like
application traffic. The control message is the cell's **exit-layer inner
payload**, and the exit-layer redundancy header (`spec/wire.md` §9.4)
carries a flag naming which control plane it belongs to:

- `FLAG_INTRO` = `1 << 3` — the terminal hop is an introduction point.
- `FLAG_RENDEZVOUS` = `1 << 4` — the terminal hop is a rendezvous point.

The registered wire types `INTRO` (`0x0D`) and `RENDEZVOUS` (`0x0E`) stay
registered and are **never sent**, the same treatment `KEY_UPDATE`,
`PADDING` (`0x06`) and `LOOP` (`0x07`) already get (ADR 0038).

Rationale: a distinct cleartext `packet_type` at every hop would let a
passive observer fingerprint "this circuit is doing a hidden-service
introduction" at the guard and every mix — exactly the leak the classical
`MSG_RELAY`-tagged HS plane has today, and exactly why ADR 0038 sends cover
and loop cells as DATA. Riding DATA makes an HS circuit
wire-indistinguishable from any other V3 circuit at every intermediate hop.
Only the terminal hop, which by construction the client or service chose as
the intro/rendezvous point, learns it is one — and it already learns that
when it receives the control message, whatever the wire tag.

### 2. Intro and rendezvous circuits are ordinary telescoped V3 circuits

The client, the service, the intro point and the rendezvous point are
reached by the existing telescoping V3 builder (ADR 0028): a real
`CREATE`/`CREATED` to the guard, then relay-mediated `EXTEND`/`EXTENDED`
to each further hop, keys from the verified consensus only. There is no
HS-specific handshake. Vanguard topology (§13.4) is expressed purely as the
hop list handed to the builder; the builder does not change.

- A **service** builds a circuit whose terminal hop is an introduction
  point and sends `INTRO_REGISTER` (below). It keeps ≥1 such circuit up.
- A **client** builds a circuit whose terminal hop is the chosen
  rendezvous point and sends `RV_ESTABLISH`; it builds a second circuit
  whose terminal hop is the service's introduction point and sends
  `INTRODUCE`.
- The **service**, on receiving an introduction, builds a circuit whose
  terminal hop is the client's rendezvous point and sends `RV_JOIN`.

### 3. INTRO-flagged inner payloads (terminal hop = introduction point)

Inner body layout, after the 16-byte redundancy header, is
`opcode(1) ‖ message`:

| Opcode | Name | Direction | Message body |
|---|---|---|---|
| `0x01` | `INTRO_REGISTER` | service → IP (forward) | `service_pubkey(32) ‖ intro_auth_pubkey(32)` |
| `0x02` | `INTRO_REGISTER_ACK` | IP → service (backward) | `service_pubkey(32)` |
| `0x03` | `INTRODUCE` | client → IP (forward); IP → service (backward) | `service_pubkey(32) ‖ u16(len) ‖ introduce_payload[len]` |

`introduce_payload` is the frozen §13.3-step-5 INTRODUCE payload
(`client_eph_pk(32) ‖ XChaCha20-Poly1305(ct)`, `hs_client`), passed through
byte-for-byte: the introduction point cannot read it (it is encrypted to the
service's DH key), and this ADR does not touch that encryption.

The introduction point keeps a table `service_pubkey → (service relay
session, intro_auth_pubkey)` from `INTRO_REGISTER`. On `INTRODUCE` it
rate-limits (§13.5: 5/min per intro circuit, PoW when congested — frozen),
then looks the target up by its `service_pubkey` and re-emits the
`INTRODUCE` message as a **backward** cell on that service's registered circuit (the service is that circuit's client). If no
service is registered for the target, or the rate limit is exceeded, the
cell is a silent discard (§0). The IP learns neither the service address
(it holds only `service_pubkey`, an ephemeral per-descriptor DH key) nor the
client's rendezvous point (that is inside the encrypted `introduce_payload`).

### 4. RENDEZVOUS-flagged inner payloads (terminal hop = rendezvous point)

| Opcode | Name | Direction | Message body |
|---|---|---|---|
| `0x01` | `RV_ESTABLISH` | client → RP (forward) | `cookie(32)` |
| `0x02` | `RV_ESTABLISHED` | RP → client (backward) | `cookie(32)` |
| `0x03` | `RV_JOIN` | service → RP (forward) | `cookie(32) ‖ service_eph_pk(32) ‖ auth_tag(32)` |
| `0x04` | `RV_JOINED` | RP → service (backward) | `cookie(32)` |
| `0x05` | `RV_DELIVER` | RP → client (backward) | `service_eph_pk(32) ‖ auth_tag(32)` |

The rendezvous point keeps a table `cookie → client relay session` from
`RV_ESTABLISH` (answered with `RV_ESTABLISHED`). On `RV_JOIN` it looks the
cookie up; on a match it **splices** the two circuits (§5), sends
`RV_DELIVER` (carrying the service's ephemeral key and auth tag) backward to
the client and `RV_JOINED` backward to the service, and drops the cookie
entry (a cookie is used once). No match, or a second `RV_JOIN` for a spliced
cookie, is a silent discard.

`cookie` is the frozen `RendezvousCookie(32)`. `service_eph_pk` and
`auth_tag` are the frozen §13.3-step-7 rendezvous values, carried through
unchanged; the client verifies `auth_tag` and derives the e2e key exactly as
today. The RP sees only the cookie and two opaque 32-byte values.

### 5. The rendezvous splice (RP joins two V3 circuits)

After a match the RP holds two `V3RelaySession`s — the client's (`A`) and
the service's (`B`) — for which it is the terminal hop. Splicing
cross-connects their data planes:

- A **forward** DATA cell arriving on `A` (from the client), with no HS
  flag, is peeled to the RP's layer as usual; its inner is then re-emitted
  as a **backward** cell on `B` (RP applies `B`'s backward layer, forwards
  toward the service). Symmetrically `B`→`A`.
- Backward cells arriving from downstream do not occur for a spliced pair
  (the RP is the terminal hop of both), so only the forward→peer-backward
  direction exists.
- The application payload is end-to-end sealed under the client↔service
  shared key (derived from `client_eph`/`service_eph`, §13.3); the RP
  cross-connects ciphertext and never opens it. This is the frozen e2e AEAD,
  now carried as the V3 exit-layer inner instead of a classical relay cell.

Teardown of either half sends `DESTROY` (ADR 0038) on that half and the RP
tears down the other half and forgets the pair. Idle spliced pairs expire on
the ordinary V3 session TTL.

Rationale: the RP already is the exit of both circuits, so re-framing a
peeled forward inner as the peer's backward inner needs no new key, no new
cell, and no plaintext — it is the same operation the exit's own backward
path (`onion_bwd::build_exit_return_cell`) performs, pointed at the other
session.

### 6. What the terminal hop does, by flag

A terminal hop (the last hop of a V3 circuit, which peels the exit layer and
would otherwise recover an IP packet) branches on the exit-layer flags:

- `FLAG_INTRO` → §3 introduction-point control.
- `FLAG_RENDEZVOUS` → §4 rendezvous-point control.
- neither, and the session is half of a spliced pair → §5 splice.
- neither, not spliced → the ordinary exit path (IP packet to the internet).

`FLAG_COVER`/`FLAG_LOOP` keep their ADR 0038 meaning and take precedence
(cover and loop are checked first). The four flag classes are mutually
exclusive on one cell.

## Security notes

- HS circuits are wire-identical to ordinary V3 circuits at every
  intermediate hop; only a chosen terminal hop learns its role (§1).
- The introduction point holds only an ephemeral per-descriptor DH key and
  cannot read the INTRODUCE payload or learn the rendezvous point (§3).
- The rendezvous point sees only a 32-byte cookie and two opaque 32-byte
  values and never opens the e2e-sealed application data (§4, §5).
- Every recognition check (flag + `check` MAC) is the frozen §9.4 keyed MAC
  in constant time; a failed check is "not for me", never an error (§0).
- A cookie and an introduction are each single-use; replays are silent
  discards. Session keys and splice state zeroize on teardown (CLAUDE.md
  invariant, ADR 0038).

## Rejected alternatives

- **Emit distinct `0x0D`/`0x0E` cells on the wire:** fingerprints HS
  circuits at every hop — the classical plane's leak, kept. Rejected for the
  same reason ADR 0038 rejected cleartext `0x06`/`0x07` cover cells.
- **A separate HS handshake / key schedule:** duplicates the V3 handshake
  and re-introduces a parallel crypto path (the defect class of CLAUDE.md
  rule 5). The frozen introduce/rendezvous ephemeral exchange rides *inside*
  V3 circuits instead.
- **RP decrypts and re-encrypts application data:** would make the RP a
  plaintext oracle. The splice cross-connects ciphertext only.
