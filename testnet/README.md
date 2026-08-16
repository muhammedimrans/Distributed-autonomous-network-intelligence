# Local test network

Addresses **S-C1** (development environment) and **TD-11** (no Dockerfiles existed).

## Topology

```
authority-1  authority-2  authority-3     <- C19 requires three
      \___________|___________/
                  |
client -> guard -> relay -> mix -> exit -> sink
```

## Non-negotiables

| Rule | Why |
|---|---|
| **Three authorities, even locally** | A conforming client refuses to bootstrap below threshold (C19 / INV-TRUST-06). A one-authority dev environment tests a non-conforming build |
| **Exit reaches `sink` only** | The compose network is `internal: true`; there is no route to the public internet |
| **No keys in the image** | An image containing a node identity is a published private key |
| **Health endpoints stay loopback** | Not published to the host — OBS-C3, INV-AUTH-05 |
| **Identities are ephemeral** | Destroyed by `down.sh`. Never reuse a dev identity on a real network |

## Usage

```
./up.sh      # build and start in dependency order
./down.sh    # tear down and destroy identities
```

## What this cannot establish

- **Containment conformance** (EDS-007 R01–R05) — container networking differs from the
  host. Native validation on all three platforms is required.
- **Authority independence** — a governance property, not a technical one. Local testing
  verifies the *mechanism*; only real operators verify the *property*.
- **Path diversity** — single host, so network, AS and operator constraints are not
  exercised realistically.

A green local run is a fast feedback loop, not a conformance verdict.
