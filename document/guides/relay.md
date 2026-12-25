# Running a relay

You need a Linux server (systemd) or Windows Server with a public address and one open UDP port. A Guard
also needs TCP 8443 for clients that connect inside TLS (level 3). An Exit reaches the internet on behalf of
others: check that your provider allows it.

You get from the network operator: the directory URL, and `dirauth_roots.toml` (the authorities' public
keys). Check the file's fingerprint with them over another channel.

## Install

```bash
sudo install -m 755 target/release/zero /usr/local/bin/zero
sudo useradd -r -m -d /home/zero -s /usr/sbin/nologin zero
sudo install -D -o zero dirauth_roots.toml /home/zero/.zero_protocol/dirauth_roots.toml

export ZERO_KEY_PASSPHRASE='…'    # encrypts the private keys on disk
sudo -E HOME=/home/zero zero node install --type mix \
     --bind 0.0.0.0:9003 --announce 203.0.113.50:9003 --dir https://directory.example
sudo chown -R zero:zero /home/zero
```

`install` creates the relay's identity, a signed descriptor (`descriptor.json`) and a systemd unit
`zero-mix.service`. The service needs the same `ZERO_KEY_PASSPHRASE`; put it in `/etc/zero_protocol/env`
(mode 600). A relay started without its installed identity refuses to run.

## Join the network

With an operator who uses enrollment (ADR 0041):

```bash
zero node enroll init --role mix --announce 203.0.113.50:9003 --network network.toml \
     --roots-fingerprint <hex> --contact you@example.org
# send enrollment-request.json to the operator; they send back a one-time code
zero node enroll activate --access-code-stdin
zero node enroll status
```

Otherwise send `descriptor.json` to the operator, who submits it.

## Operate

```bash
sudo systemctl restart zero-mix        # after joining, so it loads the consensus that lists it
journalctl -u zero-mix -f              # expect "consensus verified & accepted" every hour
zero doctor
zero backup --output relay.bak --encrypt     # needs ZERO_BACKUP_PASSWORD
zero node upgrade --check
```

`--monitor-port 9100` serves counters on `http://127.0.0.1:9100/metrics`. They are totals only: no addresses,
no per-circuit figures.

| Symptom | Cause |
|---|---|
| `cannot start relay: … run zero node install first` | No identity for this bind address in this user's home |
| Handshakes fail just after the hour | Relay and client hold different consensus periods. Clients retry once for five minutes (ADR 0050); a relay that stays behind cannot reach the directory |
| Nothing arrives | The announced UDP port is closed in the provider's firewall |
