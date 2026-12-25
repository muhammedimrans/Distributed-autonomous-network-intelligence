# What is left

One list, in order. Everything not on it is either done or deliberately out of scope (ADR 0051 §2.4).

## Before anyone else uses it

- [ ] **Finish the live testnet run.** Done on 25 December: HTTPS over TUN and SOCKS5, DNS, the guard's TLS link,
      a capture of two consecutive links, 50 of 50 fetches. Still open: an hourly change with ADR 0052 in place, a
      hop that succeeds on the ADR 0050 retry, and speed with ADR 0053.
- [ ] **Containment on Windows (WFP) and macOS (pf).** Until then the client there needs `containment = false`.
- [ ] **First tagged release**, so that `install.sh` has something to install.

## Before calling it private against a strong observer

- [ ] **Turn on constant-rate sending.** Measure `emission_scheduler` per rate step, then choose a default.
- [ ] **Cover traffic for replies.** Mixes now delay replies (ADR 0053), but the exit → client direction still has
      no cover of its own beyond the guard link. Published attacks on mixnets use it. Needs a design and an ADR.
- [ ] **Independent security review.**

## Later

- [ ] SLH-DSA offline root key above the Trust Anchors (architecture §2.2).
- [ ] Post-quantum key exchange on the guard's outer TLS (the cells inside already have it).
- [ ] Hidden services: ML-KEM in the end-to-end keys, authenticated introduction points, streams instead of the
      echo, name lookup without a DHT. ADR 0045 and the branch `claude/p4-8-dual-signed-hs-descriptors` are the start.
- [ ] Operator identity, probation and stake (ADRs 0029–0033), when there are operators.
