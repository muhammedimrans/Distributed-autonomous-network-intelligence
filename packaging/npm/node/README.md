# @zero-protocol/node

Launcher for the Zero Protocol node enrollment CLI. It runs the native `zero`
binary; it contains no protocol logic, and the Rust binary remains the only
implementation of enrollment.

> **Status: not published.** Nothing in this package has been released to npm. See
> `packaging/npm/README.md` in the repository for what remains before it can be.

## Use

```bash
export ZERO_KEY_PASSPHRASE=...     # environment only; never an argument
npx @zero-protocol/node node enroll init --role guard --announce <public-ip:port> \
    --network network-profile.toml --roots-fingerprint <hex> --contact <text>

# The access code goes on stdin, from a 0600 file, or a hidden prompt. Never argv.
npx @zero-protocol/node node enroll activate --access-code-stdin
npx @zero-protocol/node node enroll status
```

`--roots-fingerprint` must come from the network operator over a channel independent
of this package and of the profile file. Without it the binary refuses to install
trust roots, so a compromised package cannot substitute the authority set.

To run the node as a systemd service, the unit expects the binary at
`/usr/local/bin/zero`. Put the verified binary there explicitly, as root, rather
than running the launcher under `sudo`:

```bash
sudo install -m 0755 "$(npx @zero-protocol/node --zero-node-which)" /usr/local/bin/zero
```

Then follow the enrollment steps in `document/NODE_INSTALLATION_AND_MIX_CONFIGURATION.md` §0.5.

## What the launcher does, and does not do

- Picks `@zero-protocol/node-linux-x64` or `-arm64` (optional dependencies), verifies
  `bin/zero` against the SHA-256 pinned in this package, then executes it with stdio
  inherited. A mismatch, a missing pin or a missing platform package is a hard error.
- Has **no** `postinstall` (or any lifecycle script), makes no network requests, never
  calls `sudo`, never starts a service, and never logs its arguments.
- Options handled locally: `--zero-node-which` (print the verified binary path),
  `--zero-node-help`. Everything else is forwarded unchanged.

## Platforms

Linux x64 and arm64 only. There is no macOS build and Windows enrollment has not been
validated, so neither is offered; the launcher says so and exits.

If npm installed with `--omit=optional`, the platform package is missing and the
launcher tells you to reinstall without it.
