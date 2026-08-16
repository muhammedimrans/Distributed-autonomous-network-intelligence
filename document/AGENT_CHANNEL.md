# Agent → human channel (delivery)

Ephemeral agents: read this before pasting greps or git logs.

## Required delivery for greps and git logs

Paste command output **directly in the chat message body as plain text**.

- Do **not** use file attachments / uploads / empty documents.
- Do **not** write results only to a file and link them.
- Prefer a single fenced code block whose **entire** message body is that block (no prose around it), when the user asks for grep/log output alone.
- If output is long and the channel has been dropping content, split across 2–3 short messages labeled by file — still plain text in the body, never attachments.
- Short smoke check that has worked: `echo "channel test ok"` → reply with only `channel test ok`.

## Example of the shape they want (MSG_SPHINX fragment)

```
src/daemon.rs:49:    /// Rolling window of recent exit-hop k_reply values for MSG_SPHINX_REPLY
src/daemon.rs:114:/// sphinx_reply_keys window so the inbound task can verify MSG_SPHINX_REPLY
src/daemon.rs:513:                        let mut out = vec![crate::packet::MSG_SPHINX];
src/daemon.rs:2413:                                let mut out = vec![crate::packet::MSG_SPHINX];
src/daemon.rs:2449:                                // MSG_SPHINX_REPLY MAC on classical-path replies.
src/daemon.rs:2546:                    let mut out = vec![crate::packet::MSG_SPHINX];
src/daemon.rs:2621:                // MSG_SPHINX_REPLY can be MAC-verified against the per-circuit window.
src/daemon.rs:2679:                // raw bytes with no transport wrapper — MSG_SPHINX = 0x05 or
src/daemon.rs:2721:                // MSG_SPHINX replies: exit node sends back raw IP packet
src/daemon.rs:2724:                if raw[0] == packet::MSG_SPHINX || raw[0] == packet::MSG_SPHINX_REPLY {
src/daemon.rs:2725:                    // MSG_SPHINX_REPLY: exit sends raw IP reply backward through relay chain.
src/daemon.rs:2728:                    // Legacy MSG_SPHINX (0x05) bypasses MAC check for backward compat — remove
src/daemon.rs:2730:                    let authenticated = if raw[0] == packet::MSG_SPHINX_REPLY {
src/daemon.rs:2733:                            "[DIAG][sphinx-in] MSG_SPHINX_REPLY arrived: {} bytes recv_cidx={} \
```

## Applies to

- Every `grep` the user asks to see
- Every `git log` / `git status` / tip-confirm the user asks to see
