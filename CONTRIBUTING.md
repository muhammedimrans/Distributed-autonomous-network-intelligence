# Contributing

1. Read [`CLAUDE.md`](CLAUDE.md): the protocol invariants and the rules for changes. They apply to people too.
2. Pick something from [`progress.md`](progress.md), or open an issue first.
3. Anything on the wire needs an ADR in `document/decisions/`, a change in `spec/`, and a test vector, before code.

Before opening a pull request:

```bash
cargo fmt
cargo clippy --lib --bins --features authority-live -- -D warnings   # also rejects unreachable code
cargo test --lib && scripts/run_integration_tests.sh
```

- No `unwrap()` or `expect()` outside tests, unless a comment says why it cannot fail.
- No identifiers in logs: see the list in `CLAUDE.md`. `scripts/check_privacy_log_fields.sh` checks it.
- Report vulnerabilities privately: [`SECURITY.md`](SECURITY.md).

Contributions are licensed under the MIT License.
