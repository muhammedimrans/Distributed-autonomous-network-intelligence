# What is left

One list, in order. Everything not on it is either done or deliberately out of scope (ADR 0051 §2.4).

## Before anyone else uses it

- [ ] **Run the consolidated build on a live testnet** across at least one hourly boundary: TUN and SOCKS5 HTTPS,
      a capture of two consecutive links, and a hop that succeeds on the ADR 0050 retry.
- [ ] **Relays that missed a consensus.** On 2026-12-14 some relays never took the 09:00 and 10:00 documents.
      The cause is unknown. Relays now log why a refresh failed.
- [ ] **Containment on Windows (WFP) and macOS (pf).** Until then the client there needs `containment = false`.
- [ ] **Encrypt authority keys at rest**, as relay keys already are.
- [ ] **First tagged release**, so that `install.sh` has something to install.

## Before calling it private against a strong observer

- [ ] **Turn on constant-rate sending.** Measure `emission_scheduler` per rate step, then choose a default.
- [ ] **Cover and mixing for replies.** Published attacks on mixnets use the exit → client direction, which has
      neither today. Needs a design and an ADR.
- [ ] **Independent security review.**

## Later

- [ ] SLH-DSA offline root key above the Trust Anchors (architecture §2.2).
- [ ] Post-quantum key exchange on the guard's outer TLS (the cells inside already have it).
- [ ] Hidden services: ML-KEM in the end-to-end keys, authenticated introduction points, streams instead of the
      echo, name lookup without a DHT. ADR 0045 and the branch `claude/p4-8-dual-signed-hs-descriptors` are the start.
- [ ] Operator identity, probation and stake (ADRs 0029–0033), when there are operators.
