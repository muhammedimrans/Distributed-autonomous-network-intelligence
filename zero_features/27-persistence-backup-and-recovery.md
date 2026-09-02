# Persistence, Backup, and Recovery

## What It Is

The mechanism by which a node's important local state (identity, reputation, accounting, admission config, hidden-service keys, DNS signing key) is archived, restored, and validated after restoration: `zero backup`/`zero restore`/`zero recover`, implemented in `src/node_ops.rs`.

## Why Zero Protocol Uses It

Relay and hidden-service identity keys, once lost, mean losing the reputation/history and reachability associated with that identity permanently (a new install generates entirely new keys — see `02-node-installation-and-identity.md`). A straightforward backup/restore/recover path reduces the operational risk of a disk failure or migration causing permanent identity loss.

## Why It Matters for Privacy

Backups are optionally password-encrypted (`--encrypt`, password from `ZERO_BACKUP_PASSWORD`) — an unencrypted backup file containing a relay or hidden-service's private keys is a meaningful exposure if the backup medium itself isn't trusted; the option to encrypt exists specifically to reduce that risk (though, like the plaintext-fallback issue in `02-node-installation-and-identity.md`, if `ZERO_BACKUP_PASSWORD` is unset the tool warns and proceeds with an empty password rather than refusing).

## Advantages

- One command archives everything meaningful (`node.toml`, `dns_signing.key`, `reputation.db`, `accounting.db`, `hs_vanguards.json`, `admission.toml`, and every hidden-service identity key under `hs/*.key`) rather than requiring an operator to remember every relevant file.
- `zero recover` doesn't just restore — it validates the result (parses the restored `node.toml`, reports role/bind_addr) and exits non-zero on failure, so a broken restore is caught immediately rather than discovered later when the node fails to start.

## Where It Is Used

Any node role — relay, hidden-service operator, client daemon.

## When It Is Used

`backup`: on-demand, or scheduled (a daily backup systemd timer is installed automatically by `zero node install`). `restore`/`recover`: on-demand, typically after a disk failure or migration to new hardware.

## Protocol Flow

```
zero backup [--output <path>] [--encrypt]
        |
        v
archive node.toml, dns_signing.key, reputation.db, accounting.db,
        hs_vanguards.json, admission.toml, hs/*.key
        |
        v
(optional) password-encrypt from ZERO_BACKUP_PASSWORD
        |
        v
write to ~/.zero_protocol/backup_<unix-ts>.json (or --output path)


zero recover <file>
        |
        v
node_ops::run_recovery(): restore_from/restore_encrypted, THEN validate:
   parse restored node.toml as NodeConfig, report role/bind_addr
        |
        v
RecoveryReport (pass/fail per RecoveryStep) -- CLI exits 1 if !report.passed()
```

## Traffic Lifecycle

Not traffic-carrying — this is an offline, local filesystem operation.

## Cryptography

Optional password-based encryption for the backup archive (mechanism not independently confirmed in this research pass — see `key_protect.rs` for the codebase's general at-rest-protection primitives, likely reused here).

## Security Properties

Confidentiality of a backup archive is conditional on `--encrypt` and a real `ZERO_BACKUP_PASSWORD` being set — same caveat pattern as `02-node-installation-and-identity.md`'s key-protection fallback.

## Failure Behavior

`zero recover` exits 1 if the restored state fails validation — this is a fail-visible, not fail-silent, behavior; an operator running this command gets a clear pass/fail signal rather than a restore that silently produced broken state.

## Performance / Cost Considerations

No numerical data present.

## Configuration

`ZERO_BACKUP_PASSWORD` env var; default backup path `~/.zero_protocol/backup_<unix-ts>.json`.

## Production Status

**Production implemented.**

## Tests and Validation

No specific test function names for `node_ops.rs`'s backup/restore/recovery logic were enumerated in this research pass.

## Source Code

`src/node_ops.rs` (`backup_to`, `backup_encrypted`, `restore_from`, `restore_encrypted`, `run_recovery`, `default_backup_path`).

## Related ADRs / Documentation

None specifically cited.

## Known Limitations / Gaps

Password-encryption falls back to an empty password with a warning if `ZERO_BACKUP_PASSWORD` is unset, rather than refusing — consistent with the same tradeoff pattern noted in `02-node-installation-and-identity.md`.
