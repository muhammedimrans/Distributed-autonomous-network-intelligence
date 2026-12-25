# Running the authorities

Two roles produce the consensus. **Admin DAs** accept relay descriptors and vote. **Trust Anchors** check
the votes and sign; clients accept a consensus only with `k` Trust Anchor signatures. Run each on its own
machine, under different people, for the split to mean anything. The example uses one Admin DA and two Trust
Anchors on one host, which is a test setup only.

Build with `cargo build --release --features authority-live`. Set `ZERO_KEY_PASSPHRASE` for every command below: it encrypts
the key files, which are otherwise plain text readable only by their owner.

## 1. Keys

```bash
mkdir -p keys config state
zero admin-da keygen     --out keys/admin.toml --key-id admin-da-01
zero trust-anchor keygen --out keys/ta1.toml   --key-id trust-anchor-01
zero trust-anchor keygen --out keys/ta2.toml   --key-id trust-anchor-02
```

`zero roster <table> <key.toml>…` prints the public halves for pasting into the files below. What clients and
relays need is this file, `~/.zero_protocol/dirauth_roots.toml`:

```bash
{ echo 'k = 2'; zero roster authorities keys/ta1.toml keys/ta2.toml; } > dirauth_roots.toml
```

## 2. Admin DA — `config/admin.toml`

```toml
authority_id = "admin-da-01"
key_path = "keys/admin.toml"
admin_k = 1
submission_bind = "127.0.0.1:8091"          # keep on loopback (ADR 0034)
vote_export_bind = "127.0.0.1:8092"
measurement_export_bind = "127.0.0.1:8093"
probe_fingerprints = []
probe_interval_secs = 60
state_dir = "state/admin"
# require_relay_admission = true            # only admitted relays may submit
# relay_admission_path = "relays.toml"
# then append: zero roster admin_roster keys/admin.toml
```

## 3. Trust Anchors — `config/ta1.toml` (and `ta2.toml` with its own id, key, port, state)

```toml
authority_id = "trust-anchor-01"
signer_key_paths = ["keys/ta1.toml"]
admin_k = 1
trust_k = 2
admin_vote_endpoints = ["http://127.0.0.1:8092/vote"]
admin_measurement_endpoints = []
publication_bind = "127.0.0.1:0"
partial_signing = true
partial_signing_bind = "127.0.0.1:8094"
# Where the merger publishes. Required: each document names the previously
# published one, and only the published copy says which that was (ADR 0052).
reconstruct_from_url = "http://127.0.0.1:8096/api/v1/consensus"
partial_endpoints = []
state_dir = "state/ta1"
# append: zero roster admin_roster keys/admin.toml
# append: zero roster trust_roster keys/ta1.toml keys/ta2.toml
```

The merger collects the partial signatures and publishes. `config/merge.toml` is the same file with
`admin_vote_endpoints = []`, `partial_signing_bind = "127.0.0.1:0"`,
`partial_endpoints = ["http://127.0.0.1:8094/partial", "http://127.0.0.1:8095/partial"]`,
`publication_bind = "0.0.0.0:8096"` and its own `state_dir`.

## 4. Start, in this order

```bash
zero admin-da start            --config config/admin.toml
zero trust-anchor partial-sign --config config/ta1.toml
zero trust-anchor partial-sign --config config/ta2.toml
zero trust-anchor merge-start  --config config/merge.toml --interval-secs 10
curl -s http://127.0.0.1:8096/api/v1/consensus | head -c 200
```

A new consensus appears every hour. The publication port is plain HTTP; the document is signed, so a
proxy cannot forge it, but clients refuse a non-loopback `http://` directory. Put TLS in front.

## 5. Relays

```bash
zero relay-admission admit --fingerprint b2:… --label "mix, Frankfurt"
zero node submit-descriptor --admin-da http://127.0.0.1:8091/submit    # reads ~/.zero_protocol/descriptor.json
```

A relay is listed from the next consensus, at the start of the next hour. A period is published once and never
changes; restarting the merger republishes the same document from its `state_dir`. For a first start, set
`min_relays = 4` in `config/merge.toml` so that nothing is published before the first four relays are in.
If you delete an authority's state,
restart every relay: they hold a consensus that no longer matches.
