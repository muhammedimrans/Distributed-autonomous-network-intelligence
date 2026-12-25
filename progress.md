# What is left

One list, in order. Everything not on it is either done or deliberately out of scope (ADR 0051 §2.4).

## Before anyone else uses it

- [ ] **Containment on Windows (WFP) and macOS (pf).** Until then the client there needs `containment = false`.
- [ ] **No gap while reconnecting.** Connecting again or changing the level takes containment down for the seconds it takes
      to fetch the relay list and build circuits. The list that is already there, or the old circuit, could be used.
- [ ] **Routes on macOS.** The client builds there but cannot send traffic through the tunnel; connecting now says so.
- [ ] **First tagged release**, so that `install.sh` has something to install.

## Before calling it private against a strong observer

- [ ] **Uploads at level 3** run at 20 KB/s (ADR 0055). Another split between the directions, or a rate chosen before connecting.
- [ ] **Repeat on real servers:** uploads on steady circuits, and the timing attack with them turned off, for comparison.
- [ ] **A cheaper second mode** for people who cannot pay that, with padding that follows the traffic in part (Maybenot).
      Weaker by design, and it must say so.
- [ ] **Independent security review.**

## Speed (ADR 0054)

- [ ] A limit for the memory of all TCP connections together, at the exit. Each uses up to 4 MB.
- [ ] Study relays chosen by delay: the only thing that shortens the round trip itself, and a clue about the client.

## Later

- [ ] Decide whether the ADR 0050 retry earns its place. On 25 December relays took the new consensus 5 to 9 s after the
      hour. In that gap the retry fired for each circuit and failed, because the relay had moved on in the meantime; the
      ordinary second attempt connected. It can only help with a relay that stays behind for longer.
- [ ] SLH-DSA offline root key above the Trust Anchors (architecture §2.2).
- [ ] Post-quantum key exchange on the guard's outer TLS (the cells inside already have it).
- [ ] Hidden services: ML-KEM in the end-to-end keys, authenticated introduction points, streams instead of the
      echo, name lookup without a DHT. ADR 0045 and the branch `claude/p4-8-dual-signed-hs-descriptors` are the start.
- [ ] Operator identity, probation and stake (ADRs 0029–0033), when there are operators.
