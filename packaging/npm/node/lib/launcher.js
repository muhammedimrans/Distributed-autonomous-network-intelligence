'use strict';

// Launcher for the native `zero` binary (ADR 0041 D9).
//
// It does exactly three things: pick the platform package, verify the binary
// against the SHA-256 pinned in this package, and exec it with stdio inherited.
// It never elevates privileges, never starts a service, never runs at install
// time, never reads or writes the network, and never logs its arguments (the
// access code reaches the binary only through inherited stdin / the TTY).

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');

const SCOPE = '@zero-protocol';
const MAIN_PACKAGE = `${SCOPE}/node`;

// os/cpu (as reported by Node) -> platform package. Linux only: there is no
// macOS release asset and Windows enrollment has not been validated (ADR 0041 D11).
const PLATFORM_PACKAGES = {
  'linux-x64': `${SCOPE}/node-linux-x64`,
  'linux-arm64': `${SCOPE}/node-linux-arm64`,
};

class LauncherError extends Error {}

function platformKey(platform = process.platform, arch = process.arch) {
  return `${platform}-${arch}`;
}

function platformPackageName(platform, arch) {
  const key = platformKey(platform, arch);
  const name = PLATFORM_PACKAGES[key];
  if (!name) {
    throw new LauncherError(
      `unsupported platform ${key}. ${MAIN_PACKAGE} ships Linux x64 and arm64 only ` +
        '(no macOS or Windows build is published).'
    );
  }
  return name;
}

function sha256File(file) {
  const hash = crypto.createHash('sha256');
  hash.update(fs.readFileSync(file));
  return hash.digest('hex');
}

// Returns the absolute path of the verified binary, or throws LauncherError.
// `resolvePackageJson(name)` and `checksums` are injectable for tests.
function locateBinary(opts = {}) {
  const platform = opts.platform || process.platform;
  const arch = opts.arch || process.arch;
  const resolvePackageJson =
    opts.resolvePackageJson || ((name) => require.resolve(`${name}/package.json`));
  const checksums =
    opts.checksums || JSON.parse(fs.readFileSync(path.join(__dirname, 'checksums.json'), 'utf8'));

  const pkg = platformPackageName(platform, arch);
  const key = platformKey(platform, arch);

  let pkgJson;
  try {
    pkgJson = resolvePackageJson(pkg);
  } catch {
    throw new LauncherError(
      `the platform package ${pkg} is not installed. It is an optional dependency, so ` +
        'it is skipped when npm runs with --no-optional/--omit=optional. Reinstall without that flag.'
    );
  }

  const binary = path.join(path.dirname(pkgJson), 'bin', 'zero');
  let st;
  try {
    st = fs.statSync(binary);
  } catch {
    throw new LauncherError(`${pkg} does not contain bin/zero; the installation is incomplete.`);
  }
  if (!st.isFile()) {
    throw new LauncherError(`${pkg}: bin/zero is not a regular file.`);
  }

  const pinned = checksums && checksums.binaries && checksums.binaries[key];
  if (!/^[0-9a-f]{64}$/.test(pinned || '')) {
    // A checkout or an unreleased build carries no pins. Refuse rather than run
    // an unverified executable.
    throw new LauncherError(
      `no SHA-256 is pinned for ${key} in this package (${MAIN_PACKAGE} ` +
        `${checksums && checksums.version}). Refusing to run an unverified binary; ` +
        'install a published release.'
    );
  }
  const actual = sha256File(binary);
  if (actual !== pinned) {
    throw new LauncherError(
      `${pkg}: bin/zero does not match the SHA-256 pinned by ${MAIN_PACKAGE} ` +
        '(expected ' + pinned.slice(0, 12) + '…, found ' + actual.slice(0, 12) + '…). ' +
        'Refusing to run it. Reinstall; if this persists, treat the package as tampered with.'
    );
  }
  return binary;
}

const HELP = `zero-node - launcher for the Zero Protocol node enrollment CLI

Usage:
  zero-node <zero arguments...>     run the native 'zero' binary, e.g.
  zero-node node enroll init --role guard --announce <ip:port> \\
            --network <profile.toml> --roots-fingerprint <hex> --contact <text>
  zero-node node enroll activate --access-code-stdin
  zero-node node enroll status

Launcher options (handled here, not forwarded):
  --zero-node-which     print the verified path of the native binary and exit
  --zero-node-help      show this help

The access code is read from stdin, a 0600 file or an interactive prompt, never
from an argument. This launcher does not use sudo, start services, or run
anything at install time.
`;

function main(argv, deps = {}) {
  const exit = deps.exit || ((c) => process.exit(c));
  const err = deps.stderr || ((s) => process.stderr.write(s));
  const out = deps.stdout || ((s) => process.stdout.write(s));

  if (argv[0] === '--zero-node-help') {
    out(HELP);
    return exit(0);
  }

  let binary;
  try {
    binary = locateBinary(deps.locate || {});
  } catch (e) {
    if (e instanceof LauncherError) {
      err(`zero-node: ${e.message}\n`);
      return exit(1);
    }
    throw e;
  }

  if (argv[0] === '--zero-node-which') {
    out(`${binary}\n`);
    return exit(0);
  }

  const getuid = deps.getuid || (process.getuid && process.getuid.bind(process));
  const env = deps.env || process.env;
  if (getuid && getuid() === 0 && env.npm_command === 'exec') {
    err(
      'zero-node: warning: running through npx as root. Prefer running as the node\'s ' +
        'service account; do not use `sudo npx`. See the installation guide.\n'
    );
  }

  const child = (deps.spawn || spawn)(binary, argv, { stdio: 'inherit', env });
  const forward = (sig) => () => child.kill(sig);
  const handlers = ['SIGINT', 'SIGTERM', 'SIGHUP'].map((s) => [s, forward(s)]);
  for (const [s, h] of handlers) process.on(s, h);

  child.on('error', (e) => {
    err(`zero-node: could not start the native binary: ${e.code || e.message}\n`);
    exit(1);
  });
  child.on('exit', (code, signal) => {
    for (const [s, h] of handlers) process.removeListener(s, h);
    if (signal) {
      // Re-raise so the caller observes the same termination.
      process.kill(process.pid, signal);
      return;
    }
    exit(code === null ? 1 : code);
  });
}

module.exports = {
  LauncherError,
  PLATFORM_PACKAGES,
  locateBinary,
  main,
  platformKey,
  platformPackageName,
  sha256File,
};
