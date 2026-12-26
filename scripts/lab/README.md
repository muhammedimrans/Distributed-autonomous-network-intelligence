# A network on one machine

Runs the real `zero` binary in Linux network namespaces: authority, four relays, a client and a website, with the
delays of the 25 December testnet between them. Needs root, `gcc`, `python3`, `curl` and `openssl`. Nothing leaves the
machine.

```sh
cargo build --release --features authority-live,testnet-unsafe-diversity
sudo scripts/lab/run.sh target/release/zero 1 2 3          # measure these levels
sudo scripts/lab/run.sh target/release/zero direct 1       # the same without a tunnel first
```

| Setting | Meaning |
|---|---|
| `TOPOLOGY=file` | other delays; the lines `loss PERCENT` and `rate MBIT QUEUE_MS` make the network worse |
| `ROUNDS=n` | requests per figure (default 5) |
| `EXIT=file` | another version of `zero` for the exit |
| `KEEP=1` | keep the logs and print where they are |
| `SHELL_IN_CLIENT='…'` | run this in the client's namespace instead of the measurement |

`wire.c` is the internet: it moves packets between the namespaces with delay, jitter, loss and a limited rate.

`observe.py` records what passes a machine, `browse.sh` plays a person, and `attack.py` tries to find out from two
recordings which parts belong together (ADR 0055). `pool.py` looks for traces too faint for one recording (ADR 0056).

`switch.sh` checks that no other program gets out while the level is changed, the client connects again, or the network
is away (ADR 0057).
