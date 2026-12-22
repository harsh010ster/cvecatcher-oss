#!/usr/bin/env node
// Builds the source fingerprint index offline from blobless upstream clones (git trees only: no file content
// is downloaded or read). See README.md.
//
//   node tools/fingerprint-index/build.mjs --clones <dir> --out <index.json[.gz]> [--clone] [--only zlib,openssl]
//        [--versions 1.3.1,1.2.13] [--generated-at <iso>]
//
// <dir>/<owner>_<repo> must be a bare `git clone --filter=blob:none` of each library (`--clone` creates missing ones).
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { LIBRARIES, cmpVersions } from './libraries.mjs';
import { buildFingerprintIndex } from '../../packages/inventory/src/vendored/fingerprint.ts';

function args(argv) {
  const out = { only: null, versions: null, clone: false, generatedAt: new Date().toISOString() };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--clones') out.clones = argv[++i];
    else if (a === '--out') out.out = argv[++i];
    else if (a === '--only') out.only = new Set(argv[++i].split(','));
    else if (a === '--versions') out.versions = new Set(argv[++i].split(','));
    else if (a === '--generated-at') out.generatedAt = argv[++i];
    else if (a === '--clone') out.clone = true;
    else throw new Error(`unknown argument ${a}`);
  }
  if (!out.clones || !out.out) throw new Error('usage: build.mjs --clones <dir> --out <file> [--clone] [--only ids] [--versions v,v]');
  return out;
}

const git = (dir, a) => execFileSync('git', a, { cwd: dir, maxBuffer: 1 << 30 }).toString();

/** Release tags of a clone: [{ tag, version, commit }], oldest version first. */
export function releasesOf(dir, lib, versions) {
  const out = new Map();
  for (const line of git(dir, ['for-each-ref', '--format=%(refname:short) %(objectname) %(*objectname)', 'refs/tags']).split('\n')) {
    const [tag, obj, peeled] = line.trim().split(' ');
    if (!tag) continue;
    const version = lib.tags(tag);
    if (!version || cmpVersions(version, lib.min) < 0) continue;
    if (versions && !versions.has(version)) continue;
    if (!out.has(version)) out.set(version, { tag, version, commit: peeled || obj });
  }
  return [...out.values()].sort((a, b) => cmpVersions(a.version, b.version));
}

/**
 * Files of a tree: [{ path, blobId, size }] from `git ls-tree -r` WITHOUT -l: sizes would make git fetch every blob of
 * a blobless clone. Size is unknown (MAX_SAFE_INTEGER); the builder drops the empty blob and shared fingerprints.
 */
export function treeFiles(dir, rev) {
  const files = [];
  for (const rec of git(dir, ['ls-tree', '-r', '-z', rev]).split('\0')) {
    const m = /^(\d{6}) blob ([0-9a-f]{40})\t([\s\S]+)$/.exec(rec);
    if (m && m[1] !== '120000') files.push({ path: m[3], blobId: m[2], size: Number.MAX_SAFE_INTEGER });
  }
  return files;
}

async function main() {
  const o = args(process.argv.slice(2));
  const libs = [];
  for (const lib of LIBRARIES) {
    if (o.only && !o.only.has(lib.id)) continue;
    const dir = join(o.clones, lib.clone.replace('/', '_'));
    if (!existsSync(dir)) {
      if (!o.clone) { console.error(`skip ${lib.id}: no clone at ${dir} (use --clone)`); continue; }
      mkdirSync(o.clones, { recursive: true });
      execFileSync('git', ['clone', '-q', '--bare', '--filter=blob:none', `https://github.com/${lib.clone}`, dir], { stdio: 'inherit' });
    }
    const releases = releasesOf(dir, lib, o.versions).map((r) => ({ ...r, files: treeFiles(dir, r.commit) }));
    console.error(`${lib.id}: ${releases.length} releases (${releases[0]?.version ?? '-'} .. ${releases.at(-1)?.version ?? '-'})`);
    libs.push({ id: lib.id, cpes: lib.cpes, repo: lib.repo, releases });
  }
  const index = buildFingerprintIndex(libs, { generatedAt: o.generatedAt });
  const json = JSON.stringify(index);
  const data = o.out.endsWith('.gz') ? gzipSync(json, { level: 9 }) : Buffer.from(`${json}\n`);
  writeFileSync(o.out, data);
  const hashes = index.libraries.reduce((n, l) => n + Object.keys(l.hashes).length, 0);
  console.error(`wrote ${o.out}: ${index.libraries.length} libraries, ${hashes} fingerprints, ${data.length} bytes`);
}

if (import.meta.url === `file://${process.argv[1]}`) await main();
