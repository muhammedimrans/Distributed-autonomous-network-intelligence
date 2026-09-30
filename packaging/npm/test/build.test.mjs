import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { build, TARGETS } from '../scripts/build-packages.mjs';
import { HOST_KEY, HOST_SUPPORTED, NPM_ROOT, REPO_ROOT, fakeElf, makeTarball, sha256, tmp, writeSums } from './helpers.mjs';

const X64 = 'zero-v1.2.3-linux-x86_64.tar.gz';
const ARM = 'zero-v1.2.3-linux-aarch64.tar.gz';

function release({ x64 = fakeElf(0x3e, 'x64'), arm = fakeElf(0xb7, 'arm'), x64Extra, sums = true } = {}) {
  const dir = tmp('zero-npm-rel-');
  makeTarball(dir, X64, x64, x64Extra);
  makeTarball(dir, ARM, arm);
  if (sums) writeSums(dir, [X64, ARM]);
  return dir;
}
const opts = (dir) => ({ releaseDir: dir, version: '1.2.3', out: join(tmp(), 'out') });

test('builds pinned, script-free packages from a verified release', () => {
  const dir = release();
  const o = opts(dir);
  const r = build(o);

  const x64Bin = readFileSync(join(o.out, 'node-linux-x64', 'bin', 'zero'));
  assert.equal(r.pins['linux-x64'], sha256(x64Bin));
  assert.equal(statSync(join(o.out, 'node-linux-x64', 'bin', 'zero')).mode & 0o777, 0o755);

  const main = JSON.parse(readFileSync(join(o.out, 'node', 'package.json'), 'utf8'));
  assert.equal(main.name, '@zero-protocol/node');
  assert.equal(main.version, '1.2.3');
  assert.deepEqual(main.optionalDependencies, {
    '@zero-protocol/node-linux-x64': '1.2.3',
    '@zero-protocol/node-linux-arm64': '1.2.3',
  });
  const pins = JSON.parse(readFileSync(join(o.out, 'node', 'lib', 'checksums.json'), 'utf8'));
  assert.deepEqual(pins, { version: '1.2.3', binaries: r.pins });

  for (const t of TARGETS) {
    const p = JSON.parse(readFileSync(join(o.out, `node-${t.key}`, 'package.json'), 'utf8'));
    assert.deepEqual(p.os, ['linux']);
    assert.deepEqual(p.cpu, [t.cpu]);
    assert.equal(p.scripts, undefined);
    assert.equal(p.publishConfig.provenance, true);
  }
  assert.equal(main.scripts, undefined);
  // The launcher package carries no binary.
  assert.equal(existsSync(join(o.out, 'node', 'bin', 'zero')), false);
});

test('rejects a tarball whose checksum does not match SHA256SUMS.txt', () => {
  const dir = release();
  const sums = readFileSync(join(dir, 'SHA256SUMS.txt'), 'utf8').replace(/^[0-9a-f]{4}/, 'dead');
  writeFileSync(join(dir, 'SHA256SUMS.txt'), sums);
  assert.throws(() => build(opts(dir)), /checksum mismatch/);
});

test('rejects an asset that is not listed, and a missing SHA256SUMS.txt', () => {
  const dir = release();
  const lines = readFileSync(join(dir, 'SHA256SUMS.txt'), 'utf8').split('\n').filter((l) => !l.includes(ARM));
  writeFileSync(join(dir, 'SHA256SUMS.txt'), lines.join('\n') + '\n');
  assert.throws(() => build(opts(dir)), /not listed in SHA256SUMS/);
  assert.throws(() => build(opts(release({ sums: false }))), /missing .*SHA256SUMS/);
});

test('rejects unexpected archive members (path tricks, extra files)', () => {
  const dir = release({ x64Extra: { 'etc/cron.d/evil': 'x' } });
  writeSums(dir, [X64, ARM]);
  assert.throws(() => build(opts(dir)), /unexpected archive member/);
});

test('rejects a binary built for the wrong CPU, or not an ELF at all', () => {
  assert.throws(() => build(opts(release({ x64: fakeElf(0xb7) }))), /expected CPU/);
  assert.throws(() => build(opts(release({ arm: Buffer.from('#!/bin/sh\necho hi\n'.repeat(10)) }))), /not a 64-bit little-endian ELF/);
});

test('rejects a non-semver version', () => {
  const o = { ...opts(release()), version: 'latest' };
  assert.throws(() => build(o), /semver/);
});

test('npm pack contains only the allow-listed files', () => {
  const o = opts(release());
  build(o);
  const want = {
    node: ['LICENSE', 'README.md', 'bin/zero-node.js', 'lib/checksums.json', 'lib/launcher.js', 'package.json'],
    'node-linux-x64': ['LICENSE', 'README.md', 'bin/zero', 'package.json'],
    'node-linux-arm64': ['LICENSE', 'README.md', 'bin/zero', 'package.json'],
  };
  for (const [dir, files] of Object.entries(want)) {
    const cache = tmp('zero-npm-cache-');
    const out = execFileSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts', '--cache', cache],
      { cwd: join(o.out, dir), encoding: 'utf8', env: { ...process.env, npm_config_update_notifier: 'false' } });
    const got = JSON.parse(out)[0].files.map((f) => f.path).sort();
    assert.deepEqual(got, files, dir);
  }
});

test('no package.json in this tree defines a lifecycle script (no postinstall)', () => {
  const o = opts(release());
  build(o);
  const banned = ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'prepack', 'postpack', 'publish', 'postpublish'];
  for (const p of [join(NPM_ROOT, 'node', 'package.json'),
    ...['node', 'node-linux-x64', 'node-linux-arm64'].map((d) => join(o.out, d, 'package.json'))]) {
    const j = JSON.parse(readFileSync(p, 'utf8'));
    for (const b of banned) assert.equal(j.scripts && j.scripts[b], undefined, `${p} defines ${b}`);
    assert.equal(j.gypfile, undefined);
  }
});

const REAL = join(REPO_ROOT, 'target', 'release', 'zero');
const realSkip = HOST_KEY === 'linux-x64' && existsSync(REAL) ? {} : { skip: 'needs a linux-x64 host and target/release/zero' };

test('the real operator binary runs through the wrapper; secrets on argv are refused', realSkip, () => {
  const dir = tmp('zero-npm-rel-');
  makeTarball(dir, X64, readFileSync(REAL));
  makeTarball(dir, ARM, fakeElf(0xb7, 'arm'));
  writeSums(dir, [X64, ARM]);
  const o = opts(dir);
  build(o);

  // Lay out node_modules as npm would, then run the launcher from there.
  const nm = join(tmp(), 'node_modules', '@zero-protocol');
  execFileSync('mkdir', ['-p', nm]);
  for (const d of ['node', 'node-linux-x64']) execFileSync('cp', ['-r', join(o.out, d), join(nm, d)]);
  const launcher = join(nm, 'node', 'bin', 'zero-node.js');

  const usage = spawnSync(process.execPath, [launcher, 'node', 'enroll'], { encoding: 'utf8' });
  assert.match(usage.stdout + usage.stderr, /zero node enroll init/);

  const secret = 'zpa1.deadbeef.4102444800.SECRETTOKENVALUE';
  const r = spawnSync(process.execPath, [launcher, 'node', 'enroll', 'activate', '--access-code', secret],
    { encoding: 'utf8', env: { HOME: tmp(), PATH: process.env.PATH } });
  assert.notEqual(r.status, 0);
  assert.doesNotMatch(r.stdout + r.stderr, /SECRETTOKENVALUE/);
});
