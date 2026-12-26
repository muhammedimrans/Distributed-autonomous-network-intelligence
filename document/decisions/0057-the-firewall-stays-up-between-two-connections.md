# ADR 0057: The firewall stays up between two connections

**Status:** Accepted, 2026-12-26. Completes ADR 0041.
**Affects:** `src/client_runtime/daemon.rs` (`end_connection`, `connect_anew`, `reconnect_until_it_works`), `src/path/directory.rs`
(`addresses`, `new_at`). Client only; nothing changes on the wire.

## Problem

ADR 0041 says that only an explicit disconnect takes containment down. Connecting again and changing the level did so too, for the 2
to 3 s it takes to fetch the relay list and build circuits. In the lab other programs sent 200 to 400 packets in that time,
from the user's real address.

When all circuits are dead the client connects again by itself. That never worked: it left the old tunnel device in place, so the new
one could not be made, and the firewall did not let the directory through. It tried once and gave up, and the machine stayed
cut off.

## Decision

1. **While containment is up, a new connection starts inside it.** Before the old tunnel ends, the firewall is replaced, in one step, by
   one that lets out only what goes to the directory, and after the relay list is there also what goes to the guards in it.
   Once the circuits stand it is only the guards in use, as before.
2. **The directory's address is looked up while there is still a tunnel**, and kept in `~/.zero_protocol/directory_address` for when there
   is none. If it is not known, the client says so and leaves everything as it is. It never opens the firewall to look it up.
3. **After a failure the machine stays contained**, and the message says so and names `zero daemon --disconnect`.
4. **All circuits dead: end the connection, then try until it works**, after 3 s, then 6 s, up to once a minute. It stops when the user
   connects or disconnects. The relay list is verified in full each time, so trying again does not weaken anything.

The first connection after a disconnect is not covered: the user has taken the firewall down, and until the circuits stand
other programs use the network as they would without this client.

## Evidence

`scripts/lab/switch.sh`, with two programs that keep sending all the time:

| Left the machine outside the tunnel | Before | Now |
|---|---|---|
| Level 1 to 3 | 403 packets | nothing |
| Connecting again at level 2 | 291 packets | nothing |
| Six minutes without a network | nothing | nothing |
| Connecting by itself after that | fails: "Device or resource busy" | works, 15 s after the network is back |

## What was considered

- **Fetching the relay list through the old circuit.** There may be none, and it does not remove the need for the rest.
- **Letting the client's own process through, whoever it talks to.** nftables can match a user, not a program, and the client runs as root,
  like others.
- **Calling a circuit dead sooner than after five minutes.** Connections survive a shorter outage as long as their circuit does.
