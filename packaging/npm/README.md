# npm packaging for `zero node enroll` (ADR 0041 D9)

This directory builds the npm distribution of the enrollment CLI. It is a **launcher**
only: the Rust `zero` binary is the sole implementation, and nothing here duplicates
protocol or enrollment logic. Nothing has been published.

| Path | Purpose |
|---|---|
| `node/` | the `@zero-protocol/node` launcher package (checked in, binary-free) |
| `scripts/build-packages.mjs` | builds the publishable packages from an existing GitHub release |
| `test/` | `node --test test/*.test.mjs` (Node 18+, no dependencies) |

## Package layout (esbuild style)

- `@zero-protocol/node` - launcher, `bin: zero-node`. `optionalDependencies` pin the
  platform packages to the **exact** same version. `lib/checksums.json` pins the SHA-256
  of each platform binary; the launcher re-checks it on every run and refuses to run an
  unpinned or mismatching binary.
- `@zero-protocol/node-linux-x64`, `@zero-protocol/node-linux-arm64` - contain only
  `bin/zero` (a static musl build from `release.yml`), `LICENSE`, `README.md`.

Design rules, each enforced by a test: no lifecycle scripts anywhere (no `postinstall`),
no network access or `sudo` in the launcher, no argument logging, Linux x64/arm64 only
(no macOS asset exists; Windows enrollment is not validated), exact-pinned platform
versions, allow-listed `npm pack` contents.

## Building (from a published release)

```bash
# 1. Download the assets of release vX.Y.Z into ./release:
#    zero-vX.Y.Z-linux-x86_64.tar.gz, zero-vX.Y.Z-linux-aarch64.tar.gz, SHA256SUMS.txt
# 2. Build. Every tarball is checked against SHA256SUMS.txt, its member list is
#    allow-listed (bin/zero only), and the binary must be an ELF for the right CPU.
node scripts/build-packages.mjs --release-dir ./release --version X.Y.Z --out ./dist
# 3. Inspect ./dist/{node,node-linux-x64,node-linux-arm64}, then publish deliberately
#    (platform packages first, launcher last) with provenance.
```

The script never downloads or publishes anything.

## Not done - needed before this can ship

1. **Names.** `zero-node` (the name in ADR 0041 rev 3) is taken on npm by an unrelated
   package, so the scoped names above are used. The `@zero-protocol` npm organisation
   must be created and owned by the project first; until then the names are unclaimed.
   Names are constants at the top of `scripts/build-packages.mjs` and
   `node/lib/launcher.js`.
2. **A published, signed release.** The builder consumes one; none exists yet, and
   release signing is not started.
3. **Publish job: written, never run.** `.github/workflows/publish-npm.yml` is
   `workflow_dispatch` only (inputs: release tag, `dry_run` defaulting to true, `auth`).
   The `build` job has no secrets and stops after auditing the packages. The `publish`
   job runs only when `dry_run` is false and is gated by a `npm-publish` GitHub
   Environment, which you must create with required reviewers. Provenance needs npm
   trusted publishing: the very first publish of each package name has to use
   `auth = token` (an `NPM_TOKEN` environment secret), after which each package's
   Trusted Publisher is configured on npmjs.com and `auth = oidc` is used. The workflow
   has not been run on GitHub; run it as a dry run first.
4. **Windows/macOS.** Out of scope until enrollment there is validated.
