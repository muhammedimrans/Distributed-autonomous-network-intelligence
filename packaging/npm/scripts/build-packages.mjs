#!/usr/bin/env node
// Builds the publishable npm packages from an already-published GitHub release.
//
//   node scripts/build-packages.mjs --release-dir <dir> --version <x.y.z> --out <dir> [--tag vX.Y.Z]
//
// <dir> holds the release assets exactly as release.yml publishes them:
//   zero-<tag>-linux-x86_64.tar.gz, zero-<tag>-linux-aarch64.tar.gz, SHA256SUMS.txt
//
// Nothing is downloaded and nothing is published here. Every tarball is checked
// against SHA256SUMS.txt, its member list is allow-listed, and the extracted
// binary must be an ELF executable for the expected CPU before it is packaged.
// The SHA-256 of each binary is then pinned into the launcher package
// (lib/checksums.json), which the launcher re-verifies on every run.

import { createHash } from 'node:crypto';
import {
  chmodSync, copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync,
  rmSync, writeFileSync,
} from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const NPM_ROOT = resolve(HERE, '..');
const SCOPE = '@zero-protocol';
const MAIN = `${SCOPE}/node`;

// npm os/cpu, release asset arch, ELF e_machine.
export const TARGETS = [
  { key: 'linux-x64', cpu: 'x64', asset: 'x86_64', machine: 0x3e },
  { key: 'linux-arm64', cpu: 'arm64', asset: 'aarch64', machine: 0xb7 },
];

export function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

export function parseSums(text) {
  const map = new Map();
  for (const line of text.split('\n')) {
    const m = /^([0-9a-fA-F]{64}) [ *]?(\S+)$/.exec(line.trim());
    if (m) map.set(m[2], m[1].toLowerCase());
  }
  return map;
}

export function assertElf(buf, machine, label) {
  // \x7fELF, 64-bit, little-endian, ET_EXEC (2) or ET_DYN (3, static-PIE), expected CPU.
  const ok =
    buf.length > 64 &&
    buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46 &&
    buf[4] === 2 && buf[5] === 1 &&
    (buf.readUInt16LE(16) === 2 || buf.readUInt16LE(16) === 3) &&
    buf.readUInt16LE(18) === machine;
  if (!ok) {
    throw new Error(`${label}: not a 64-bit little-endian ELF executable for the expected CPU`);
  }
}

const ALLOWED_MEMBERS = new Set(['.', 'bin', 'bin/zero']);

export function assertTarballMembers(tarball) {
  const listing = execFileSync('tar', ['-tzf', tarball], { encoding: 'utf8' })
    .split('\n').filter(Boolean)
    .map((n) => n.replace(/^\.\//, '').replace(/\/$/, '') || '.');
  for (const name of listing) {
    if (!ALLOWED_MEMBERS.has(name)) {
      throw new Error(`${tarball}: unexpected archive member "${name}" (allowed: bin/zero only)`);
    }
  }
  if (!listing.includes('bin/zero')) throw new Error(`${tarball}: bin/zero missing`);
}

function parseArgs(argv) {
  const a = {};
  for (let i = 0; i < argv.length; i += 2) {
    if (!argv[i].startsWith('--')) throw new Error(`unexpected argument ${argv[i]}`);
    a[argv[i].slice(2)] = argv[i + 1];
  }
  return a;
}

export function build({ releaseDir, version, out, tag }) {
  if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) {
    throw new Error(`--version must be a semver like 1.2.3 (got "${version}")`);
  }
  tag = tag || `v${version}`;
  const sumsPath = join(releaseDir, 'SHA256SUMS.txt');
  if (!existsSync(sumsPath)) throw new Error(`missing ${sumsPath}`);
  const sums = parseSums(readFileSync(sumsPath, 'utf8'));

  if (existsSync(out)) rmSync(out, { recursive: true });
  mkdirSync(out, { recursive: true });

  const pins = {};
  const optionalDependencies = {};
  const work = mkdtempSync(join(tmpdir(), 'zero-npm-'));
  try {
    for (const t of TARGETS) {
      const asset = `zero-${tag}-linux-${t.asset}.tar.gz`;
      const tarball = join(releaseDir, asset);
      if (!existsSync(tarball)) throw new Error(`missing release asset ${asset}`);
      const want = sums.get(asset);
      if (!want) throw new Error(`${asset} is not listed in SHA256SUMS.txt`);
      const got = sha256Hex(readFileSync(tarball));
      if (got !== want) throw new Error(`${asset}: checksum mismatch (SHA256SUMS.txt says ${want}, file is ${got})`);

      assertTarballMembers(tarball);
      const dir = join(work, t.key);
      mkdirSync(dir);
      execFileSync('tar', ['-xzf', tarball, '-C', dir, '--no-same-owner', '--no-same-permissions']);
      const bin = readFileSync(join(dir, 'bin', 'zero'));
      assertElf(bin, t.machine, `${asset}:bin/zero`);

      const name = `${SCOPE}/node-${t.key}`;
      const pkgDir = join(out, `node-${t.key}`);
      mkdirSync(join(pkgDir, 'bin'), { recursive: true });
      writeFileSync(join(pkgDir, 'bin', 'zero'), bin);
      chmodSync(join(pkgDir, 'bin', 'zero'), 0o755);
      copyFileSync(join(NPM_ROOT, 'node', 'LICENSE'), join(pkgDir, 'LICENSE'));
      writeFileSync(join(pkgDir, 'README.md'),
        `# ${name}\n\nNative \`zero\` binary for Linux ${t.cpu}, from GitHub release ${tag}.\n` +
        `Do not install this directly; it is pulled in by [${MAIN}](https://www.npmjs.com/package/${MAIN}).\n` +
        `SHA-256 of bin/zero: \`${sha256Hex(bin)}\`\n`);
      writeFileSync(join(pkgDir, 'package.json'), JSON.stringify({
        name,
        version,
        description: `Zero Protocol node binary for Linux ${t.cpu} (used by ${MAIN})`,
        license: 'MIT',
        os: ['linux'],
        cpu: [t.cpu],
        files: ['bin/zero', 'README.md', 'LICENSE'],
        repository: {
          type: 'git',
          url: 'git+https://github.com/muhammedimrans/Distributed-autonomous-network-intelligence.git',
        },
        publishConfig: { access: 'public', provenance: true },
      }, null, 2) + '\n');

      pins[t.key] = sha256Hex(bin);
      optionalDependencies[name] = version; // exact pin, no range
    }

    const mainOut = join(out, 'node');
    cpSync(join(NPM_ROOT, 'node'), mainOut, { recursive: true });
    const pj = JSON.parse(readFileSync(join(mainOut, 'package.json'), 'utf8'));
    pj.version = version;
    pj.optionalDependencies = optionalDependencies;
    writeFileSync(join(mainOut, 'package.json'), JSON.stringify(pj, null, 2) + '\n');
    writeFileSync(join(mainOut, 'lib', 'checksums.json'),
      JSON.stringify({ version, binaries: pins }, null, 2) + '\n');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
  return { pins, optionalDependencies };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const a = parseArgs(process.argv.slice(2));
    for (const k of ['release-dir', 'version', 'out']) {
      if (!a[k]) throw new Error(`missing --${k}`);
    }
    const r = build({ releaseDir: resolve(a['release-dir']), version: a.version, out: resolve(a.out), tag: a.tag });
    for (const [k, v] of Object.entries(r.pins)) console.log(`${k}  ${v}`);
    console.log(`built into ${resolve(a.out)}; nothing was published.`);
  } catch (e) {
    console.error(`build-packages: ${e.message}`);
    process.exit(1);
  }
}
