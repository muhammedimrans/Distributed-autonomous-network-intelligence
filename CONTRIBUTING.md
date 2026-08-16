# Contributing to Zero Protocol

Zero Protocol is pre-alpha. Contributions are welcome but please read this
document before opening a PR.

## Before you start

1. Check `Security/NEXTPLAN.md` — if the work you want to do is already
   scheduled, comment on the relevant GitHub issue or open one to coordinate.
2. Read `Security/SECURITY_AUDIT.md` — understand the known open findings.
   Do not introduce code that worsens any existing finding.
3. Run `cargo build && cargo test` on your branch before opening a PR.

## Development setup

```bash
# Linux / macOS
git clone https://github.com/muhammedimrans/Zero_VPN
cd Zero_VPN
cargo build
cargo test

# Windows — requires wintun.dll (see build.rs when available)
cargo build --target x86_64-pc-windows-msvc
```

## Code style

- `cargo fmt` before committing.
- Zero new `cargo clippy` warnings on the files you touch.
- No `unwrap()` / `expect()` in non-test code unless the panic is truly
  impossible and a comment explains why.
- No new `eprintln!` / `println!` in hot paths — use `tracing::` macros.
- No new `unsafe` blocks without a documented safety invariant.

## Commit messages

```
<type>(<scope>): <short summary>

<body — optional>

Co-Authored-By: Your Name <email>
```

Types: `feat`, `fix`, `docs`, `test`, `chore`, `refactor`, `perf`, `security`.

## Pull request checklist

- [ ] `cargo fmt --check` passes
- [ ] `cargo clippy` — no new warnings on changed files
- [ ] `cargo test` — all tests pass
- [ ] Security impact considered and noted in PR description
- [ ] Relevant finding in `SECURITY_AUDIT.md` updated if applicable
- [ ] `Security/NEXTPLAN.md` status box ticked if closing a tracked item

## Security contributions

See `SECURITY.md` for the vulnerability disclosure process. Do not include
proof-of-concept exploits or live credentials in PRs.

## License

By contributing, you agree that your contributions will be licensed under
the MIT License (see `LICENSE`).
