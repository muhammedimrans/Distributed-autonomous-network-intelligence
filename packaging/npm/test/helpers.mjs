import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, cpSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const HERE = dirname(fileURLToPath(import.meta.url));
export const NPM_ROOT = resolve(HERE, '..');
export const REPO_ROOT = resolve(NPM_ROOT, '..', '..');

export const sha256 = (b) => createHash('sha256').update(b).digest('hex');
export const tmp = (p = 'zero-npm-test-') => mkdtempSync(join(tmpdir(), p));

/** Minimal 64-bit LE ELF header (e_machine: 0x3e x86-64, 0xb7 aarch64) plus payload. */
export function fakeElf(machine, payload = '') {
  const h = Buffer.alloc(64);
  h.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], 0);
  h.writeUInt16LE(2, 16);
  h.writeUInt16LE(machine, 18);
  return Buffer.concat([h, Buffer.from(payload)]);
}

/** A tarball laid out like release.yml's: ./bin/zero. */
export function makeTarball(dir, name, binBytes, extra = {}) {
  const stage = tmp('zero-npm-stage-');
  mkdirSync(join(stage, 'bin'));
  writeFileSync(join(stage, 'bin', 'zero'), binBytes);
  chmodSync(join(stage, 'bin', 'zero'), 0o755);
  for (const [p, c] of Object.entries(extra)) {
    mkdirSync(dirname(join(stage, p)), { recursive: true });
    writeFileSync(join(stage, p), c);
  }
  execFileSync('tar', ['-czf', join(dir, name), '-C', stage, '.']);
  return join(dir, name);
}

export function writeSums(dir, names) {
  const lines = names.map((n) => `${sha256(readFileSync(join(dir, n)))}  ${n}`);
  writeFileSync(join(dir, 'SHA256SUMS.txt'), lines.join('\n') + '\n');
}

/**
 * Lay out a node_modules tree the way npm would: the launcher package plus one
 * platform package holding `binBytes`, with `pinBytes` pinned in checksums.json.
 */
export function installLayout(root, { binBytes, pinBytes = binBytes, key }) {
  const scope = join(root, 'node_modules', '@zero-protocol');
  const main = join(scope, 'node');
  cpSync(join(NPM_ROOT, 'node'), main, { recursive: true });
  writeFileSync(join(main, 'lib', 'checksums.json'),
    JSON.stringify({ version: '9.9.9', binaries: { [key]: sha256(pinBytes) } }));
  const plat = join(scope, `node-${key}`);
  mkdirSync(join(plat, 'bin'), { recursive: true });
  writeFileSync(join(plat, 'package.json'), JSON.stringify({ name: `@zero-protocol/node-${key}`, version: '9.9.9' }));
  writeFileSync(join(plat, 'bin', 'zero'), binBytes);
  chmodSync(join(plat, 'bin', 'zero'), 0o755);
  return { main, launcher: join(main, 'bin', 'zero-node.js') };
}

export const HOST_KEY = `${process.platform}-${process.arch}`;
export const HOST_SUPPORTED = HOST_KEY === 'linux-x64' || HOST_KEY === 'linux-arm64';
