import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { HOST_KEY, HOST_SUPPORTED, NPM_ROOT, installLayout, tmp } from './helpers.mjs';

const require = createRequire(import.meta.url);
const L = require(join(NPM_ROOT, 'node', 'lib', 'launcher.js'));

test('platform mapping: Linux x64/arm64 only', () => {
  assert.equal(L.platformPackageName('linux', 'x64'), '@zero-protocol/node-linux-x64');
  assert.equal(L.platformPackageName('linux', 'arm64'), '@zero-protocol/node-linux-arm64');
  for (const [p, a] of [['darwin', 'arm64'], ['darwin', 'x64'], ['win32', 'x64'], ['linux', 'ia32'], ['freebsd', 'x64']]) {
    assert.throws(() => L.platformPackageName(p, a), /unsupported platform/, `${p}-${a}`);
  }
});

test('macOS is refused with a clear message, never a fallback', () => {
  const r = spawnSync(process.execPath, ['-e',
    "Object.defineProperty(process,'platform',{value:'darwin'});" +
    `require(${JSON.stringify(join(NPM_ROOT, 'node', 'lib', 'launcher.js'))}).main(['node','enroll','status'])`,
  ], { encoding: 'utf8' });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /unsupported platform darwin-/);
  assert.match(r.stderr, /Linux x64 and arm64 only/);
});

const pkgJson = (dir) => () => join(dir, 'package.json');

test('locateBinary fails closed', () => {
  const dir = tmp();
  writeFileSync(join(dir, 'package.json'), '{}');
  const base = { platform: 'linux', arch: 'x64' };

  assert.throws(() => L.locateBinary({ ...base, resolvePackageJson: () => { throw new Error('nf'); }, checksums: {} }),
    /not installed/);
  // package present, binary absent
  assert.throws(() => L.locateBinary({ ...base, resolvePackageJson: pkgJson(dir), checksums: {} }),
    /does not contain bin\/zero/);
});

const skipHost = HOST_SUPPORTED ? {} : { skip: `host ${HOST_KEY} is not a supported platform` };

function run(layout, args, opts = {}) {
  return spawnSync(process.execPath, [layout.launcher, ...args], { encoding: 'utf8', ...opts });
}
const stub = (body) => Buffer.from(`#!/bin/sh\n${body}\n`);

test('execs the verified binary: argv, stdin, exit code and env pass through', skipHost, () => {
  const root = tmp();
  const bin = stub('printf "args=%s\\n" "$*"; printf "stdin=%s\\n" "$(cat)"; printf "env=%s\\n" "$ZERO_KEY_PASSPHRASE"; exit 7');
  const l = installLayout(root, { binBytes: bin, key: HOST_KEY });
  const r = run(l, ['node', 'enroll', 'status', '--x'], { input: 'zpa1.code-on-stdin', env: { ...process.env, ZERO_KEY_PASSPHRASE: 'pp' } });
  assert.equal(r.status, 7);
  assert.match(r.stdout, /args=node enroll status --x/);
  assert.match(r.stdout, /stdin=zpa1\.code-on-stdin/);
  assert.match(r.stdout, /env=pp/);
});

test('refuses a binary that does not match the pinned SHA-256', skipHost, () => {
  const root = tmp();
  const ran = join(root, 'RAN');
  const good = stub('echo good');
  const evil = stub(`touch ${ran}; echo pwned`);
  const l = installLayout(root, { binBytes: evil, pinBytes: good, key: HOST_KEY });
  const r = run(l, ['node', 'enroll', 'status']);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /does not match the SHA-256 pinned/);
  assert.doesNotMatch(r.stdout, /pwned/);
  assert.throws(() => require('node:fs').statSync(ran), /ENOENT/, 'tampered binary must not run');
});

test('refuses to run when no checksum is pinned (unreleased checkout)', skipHost, () => {
  const root = tmp();
  const l = installLayout(root, { binBytes: stub('echo hi'), key: HOST_KEY });
  writeFileSync(join(l.main, 'lib', 'checksums.json'), JSON.stringify({ version: '0.0.0-development', binaries: {} }));
  const r = run(l, ['node', 'enroll', 'status']);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /Refusing to run an unverified binary/);
});

test('--zero-node-which prints the verified path; help is handled locally', skipHost, () => {
  const root = tmp();
  const l = installLayout(root, { binBytes: stub('echo hi'), key: HOST_KEY });
  const w = run(l, ['--zero-node-which']);
  assert.equal(w.status, 0);
  assert.equal(w.stdout.trim(), join(root, 'node_modules', '@zero-protocol', `node-${HOST_KEY}`, 'bin', 'zero'));
  const h = run(l, ['--zero-node-help']);
  assert.equal(h.status, 0);
  assert.match(h.stdout, /never\s+from an argument/);
});

test('missing platform package explains the optional-dependency cause', skipHost, () => {
  const root = tmp();
  const l = installLayout(root, { binBytes: stub('echo hi'), key: HOST_KEY });
  require('node:fs').rmSync(join(root, 'node_modules', '@zero-protocol', `node-${HOST_KEY}`), { recursive: true });
  const r = run(l, ['node', 'enroll', 'status']);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /omit=optional/);
});

test('the launcher never logs its arguments', skipHost, () => {
  const root = tmp();
  const l = installLayout(root, { binBytes: stub('exit 0'), key: HOST_KEY });
  const r = run(l, ['node', 'enroll', 'activate', '--access-code', 'SUPERSECRET']);
  assert.doesNotMatch(r.stdout + r.stderr, /SUPERSECRET/);
});

test('warns, but does not block, when run as root through npx', skipHost, () => {
  const root = tmp();
  const l = installLayout(root, { binBytes: stub('exit 0'), key: HOST_KEY });
  const r = run(l, ['node', 'enroll', 'status'], { env: { ...process.env, npm_command: 'exec' } });
  assert.equal(r.status, 0);
  if (process.getuid && process.getuid() === 0) assert.match(r.stderr, /do not use `sudo npx`/);
});
