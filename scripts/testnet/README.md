# Test network on Google Cloud

Startup scripts for six Ubuntu 24.04 servers: `authority.sh` (builds the code and runs the Admin DA, two Trust
Anchors and the merger), `relay.sh` (guard, two mixes, exit) and `client.sh` (connects and tests). Results appear
on the serial console as lines that start with `ZPSTATUS`. For testing only: all authority keys are on one server.

Instance metadata:

| Server | Keys |
|---|---|
| authority | `zp-commit`: the full commit hash to build |
| relays | `zp-role` (`guard`, `mix`, `exit`), `zp-port`, `zp-label` (`guard`, `mix1`, `mix2`, `exit`), `zp-authority-ip`, `zp-use-patched=1`; on the guard also `zp-capture=1` with `zp-relay-ips` (all four, with commas); on the exit `zp-watch-ip`: the client's address, which must never show up there; to record a line `zp-record` (the file `record.py`) and `zp-record-args`: `except` and the addresses that are not on that line |
| client | `zp-authority-ip`, `zp-use-patched=1`, `zp-stress-n`, `zp-cycles`, `zp-levels` (such as `3 1:2`: level 3 as it is, level 1 at `steady_rate = 2`), `zp-rollover=1` for the hourly change, `zp-browse` (levels, as before) to browse for 7 minutes each while the lines are recorded (`zp-record` here too) |

Allow UDP 9001-9010 and TCP 8443 to the relays. Put them in networks that differ in their first two address bytes, or
no four-hop path exists. To test another commit, set `zp-commit`, reset the authority, then the relays and the
client. Give every server a maximum run time.
