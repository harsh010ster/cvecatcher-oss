/**
 * Pnpm >= 11 multi-document lockfiles, deno.lock, bun.lockb, tolerant upgrade selection.
 * Fixtures are minimal reproductions from dogfood round 2 (vscode, woocommerce, grafana, denoland/fresh, hono).
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { Advisory, AffectedRange, PackageVersion } from '@cvecatcher/contracts';
import { SimpleSemverScheme } from '@cvecatcher/contracts/fakes';
import {
  ManifestParseError, NPM_LOCKFILE_NAMES, NpmAdapter, computeMinimalSafeUpgrade, evaluableRanges, parseNpmLockfile, parseNpmManifest,
  parsePnpmDocuments, stripDenoPeerSuffix, type LockfileDeclaration, type ManifestFiles,
} from '../../src/npm/index.js';
import { RecordedHttpClient } from '@cvecatcher/platform-core';

const fxPath = (f: string) => fileURLToPath(new URL(`./fixtures/${f}`, import.meta.url));
const rows = (ds: LockfileDeclaration[]) =>
  ds.map((d) => `${d.manifestPath}|${d.name}@${d.resolved}|${d.direct ? 'direct' : 'transitive'}|${d.scope ?? '-'}${d.nonRegistry ? '|nonRegistry' : ''}`);
function repo(files: Record<string, string>): ManifestFiles {
  return { read: (p) => files[p], listDirs: () => [] };
}

// ---------------------------------------------------------------- pnpm >= 11
/** The vscode repro (a test scan of vscode, bug 1) plus a second importer and a catalog (woocommerce). */
const PNPM_MULTI = `---
lockfileVersion: '9.0'

importers:

  .:
    configDependencies: {}
    packageManagerDependencies:
      pnpm:
        specifier: 12.16.0
        version: 12.16.0

packages:

  '@pnpm/exe.linux-x64@12.16.0':
    resolution: {integrity: sha512-z}
    cpu: [x64]
    os: [linux]

  pnpm@12.16.0:
    resolution: {integrity: sha512-x}

snapshots:

  '@pnpm/exe.linux-x64@12.16.0':
    optional: true

  pnpm@12.16.0:
    optionalDependencies:
      '@pnpm/exe.linux-x64': 12.16.0

---
lockfileVersion: '9.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

catalogs:
  tooling:
    typescript:
      specifier: ^5.7.0
      version: 5.7.2

importers:

  .:
    dependencies:
      a:
        specifier: ^1.0.0
        version: 1.0.0
    devDependencies:
      typescript:
        specifier: 'catalog:tooling'
        version: 5.7.2

  extensions/emmet:
    dependencies:
      image-size:
        specifier: ~1.0.0
        version: 1.0.2
      a:
        specifier: workspace:*
        version: link:../..

packages:

  a@1.0.0:
    resolution: {integrity: sha512-y}

  c@2.0.0:
    resolution: {integrity: sha512-c}

  image-size@1.0.2:
    resolution: {integrity: sha512-i}

  typescript@5.7.2:
    resolution: {integrity: sha512-t}

snapshots:

  a@1.0.0:
    dependencies:
      c: 2.0.0

  c@2.0.0: {}

  image-size@1.0.2: {}

  typescript@5.7.2: {}
`;

describe('pnpm-lock.yaml written by pnpm >= 11 (two YAML documents; dogfood grafana, vscode, woocommerce)', () => {
  it('splits the env document (pnpm self-install) from the project document', () => {
    const docs = parsePnpmDocuments('pnpm-lock.yaml', PNPM_MULTI);
    expect(docs.env).toHaveLength(1);
    expect(Object.keys(docs.project.importers as object)).toEqual(['.', 'extensions/emmet']);
  });

  it('parseNpmLockfile: every importer is read; pnpm and @pnpm/exe.* are development tooling, never direct', () => {
    expect(rows(parseNpmLockfile('pnpm-lock.yaml', PNPM_MULTI))).toEqual([
      'pnpm-lock.yaml|@pnpm/exe.linux-x64@12.16.0|transitive|development',
      'pnpm-lock.yaml|a@1.0.0|direct|runtime',
      'pnpm-lock.yaml|c@2.0.0|transitive|runtime',
      'extensions/emmet/package.json|image-size@1.0.2|direct|runtime',
      'pnpm-lock.yaml|pnpm@12.16.0|transitive|development',
      'pnpm-lock.yaml|typescript@5.7.2|direct|development',
    ]);
  });

  it('catalog: specifiers resolve to the catalog range (constraints for Watch / Fix)', () => {
    const ts = parseNpmLockfile('pnpm-lock.yaml', PNPM_MULTI).find((d) => d.name === 'typescript')!;
    expect(ts.constraint).toBe('^5.7.0');
    expect(parseNpmManifest('pnpm-lock.yaml', PNPM_MULTI).find((d) => d.name === 'typescript')!.constraint).toBe('^5.7.0');
  });

  it('parseNpmManifest (adapter.parseManifest, used by Watch constraintFor) reads the project document only', () => {
    expect(parseNpmManifest('web/pnpm-lock.yaml', PNPM_MULTI).map((d) => `${d.name}@${d.resolved}|${d.constraint}|${d.direct}`)).toEqual([
      'a@1.0.0|^1.0.0|true', 'image-size@1.0.2|~1.0.0|true', 'typescript@5.7.2|^5.7.0|true',
    ]);
  });

  it('a single-document lockfile parses exactly as before; an env-only lockfile has no project packages', () => {
    const single = PNPM_MULTI.slice(PNPM_MULTI.indexOf('---', 3) + 4);
    expect(rows(parseNpmLockfile('pnpm-lock.yaml', single)).filter((r) => !r.includes('pnpm'))).toEqual(
      rows(parseNpmLockfile('pnpm-lock.yaml', PNPM_MULTI)).filter((r) => !r.includes('pnpm')),
    );
    const envOnly = PNPM_MULTI.slice(0, PNPM_MULTI.indexOf('---', 3));
    expect(parseNpmLockfile('pnpm-lock.yaml', envOnly).every((d) => !d.direct && d.scope === 'development')).toBe(true);
    expect(parseNpmManifest('pnpm-lock.yaml', envOnly)).toEqual([]);
  });

  it('invalid YAML is still a ManifestParseError (never echoes content)', () => {
    expect(() => parseNpmLockfile('pnpm-lock.yaml', '---\na: [\n---\nb: 1\n')).toThrow(ManifestParseError);
    expect(() => parseNpmManifest('pnpm-lock.yaml', 'importers: [1, 2')).toThrow(ManifestParseError);
  });

  it('is deterministic', () => {
    expect(JSON.stringify(parseNpmLockfile('pnpm-lock.yaml', PNPM_MULTI))).toBe(JSON.stringify(parseNpmLockfile('pnpm-lock.yaml', PNPM_MULTI)));
  });
});

// ---------------------------------------------------------------- deno.lock
/** deno.lock v5 (dogfood denoland/fresh): peer-suffixed npm keys, name-only dependency refs, an alias, jsr, members. */
const DENO_V5 = JSON.stringify({
  version: '5',
  specifiers: {
    'jsr:@std/http@^1.0.15': '1.0.25',
    'npm:a@1': '1.0.0',
    'npm:vite@^7.1.4': '7.3.1_picomatch@4.0.3',
    'npm:b@^2': '2.1.0',
    'npm:qs@^6.14.0': '6.14.0',
  },
  jsr: { '@std/http@1.0.25': { integrity: 'x', dependencies: ['jsr:@std/path'] } },
  npm: {
    'a@1.0.0': { integrity: 'sha512-a' },
    'b@2.1.0': { integrity: 'sha512-b', dependencies: ['c'] },
    'c@3.0.0': { integrity: 'sha512-c', dependencies: ['wrap-ansi-cjs@npm:wrap-ansi@7.0.0'] },
    'wrap-ansi@7.0.0': { integrity: 'sha512-w' },
    'vite@7.3.1_picomatch@4.0.3': { integrity: 'sha512-v', dependencies: ['picomatch@4.0.3', 'rollup@4.55.1'], optionalDependencies: ['fsevents'] },
    'picomatch@4.0.3': { integrity: 'sha512-p' },
    'picomatch@2.3.1': { integrity: 'sha512-p2' },
    'rollup@4.55.1': { integrity: 'sha512-r' },
    'fsevents@2.3.3': { integrity: 'sha512-f', os: ['darwin'] },
    'qs@6.14.0': { integrity: 'sha512-q' },
  },
  workspace: {
    dependencies: ['jsr:@std/http@^1.0.15', 'npm:a@1', 'npm:vite@^7.1.4'],
    members: {
      'packages/x': { dependencies: ['npm:b@^2', 'npm:vite@^7.1.4'] },
      'packages/plugin-vite': { dependencies: ['npm:qs@^6.14.0'] },
    },
  },
});

describe('deno.lock (dogfood denoland/fresh)', () => {
  it('strips the Deno peer suffix ("_" is not legal in SemVer)', () => {
    expect(stripDenoPeerSuffix('7.3.1_@types+node@24.9.2_picomatch@4.0.3')).toBe('7.3.1');
    expect(stripDenoPeerSuffix('2.4.11_preact@10.29.1_vite@7.3.1__@types+node@24.9.2')).toBe('2.4.11');
    expect(stripDenoPeerSuffix('1.0.0-rc.1')).toBe('1.0.0-rc.1');
  });

  it('v5: root and member imports are direct (member deps on the member deno.json); jsr is not npm', () => {
    const files = repo({ 'packages/x/deno.json': '{}', 'packages/plugin-vite/deno.json': '{}' });
    expect(rows(parseNpmLockfile('deno.lock', DENO_V5, files))).toEqual([
      'deno.lock|a@1.0.0|direct|runtime',
      'packages/x/deno.json|b@2.1.0|direct|runtime',
      'deno.lock|c@3.0.0|transitive|runtime',
      'deno.lock|fsevents@2.3.3|transitive|runtime',
      'deno.lock|picomatch@2.3.1|transitive|-',
      'deno.lock|picomatch@4.0.3|transitive|runtime',
      'packages/plugin-vite/deno.json|qs@6.14.0|direct|runtime',
      'deno.lock|rollup@4.55.1|transitive|runtime',
      'deno.lock|vite@7.3.1|direct|runtime',
      'packages/x/deno.json|vite@7.3.1|direct|runtime',
      'deno.lock|wrap-ansi@7.0.0|transitive|runtime',
    ]);
    const decl = parseNpmLockfile('deno.lock', DENO_V5, files);
    expect(decl.some((d) => d.name.includes('std'))).toBe(false);
    expect(decl.find((d) => d.name === 'vite' && d.manifestPath === 'deno.lock')!.constraint).toBe('^7.1.4');
  });

  it('a member without deno.json but with package.json (packageJson section) uses package.json and its dev flags', () => {
    const lock = JSON.stringify({
      version: '5',
      specifiers: { 'npm:a@1': '1.0.0', 'npm:t@^5': '5.0.0' },
      npm: { 'a@1.0.0': { integrity: 'x' }, 't@5.0.0': { integrity: 'y' } },
      workspace: { members: { web: { packageJson: { dependencies: ['npm:a@1', 'npm:t@^5'] } } } },
    });
    const files = repo({ 'web/package.json': JSON.stringify({ dependencies: { a: '1' }, devDependencies: { t: '^5' } }) });
    expect(rows(parseNpmLockfile('app/deno.lock', lock, { read: (p) => files.read(p.replace(/^app\//, '')), listDirs: () => [] }))).toEqual([
      'app/web/package.json|a@1.0.0|direct|runtime',
      'app/web/package.json|t@5.0.0|direct|development',
    ]);
  });

  it('v4 (dependency maps) and v3 (packages section, "npm:" specifier values)', () => {
    const v4 = JSON.stringify({
      version: '4',
      specifiers: { 'npm:chalk@5': '5.3.0_x@1.0.0' },
      npm: { 'chalk@5.3.0_x@1.0.0': { integrity: 'c', dependencies: { x: 'x@1.0.0' } }, 'x@1.0.0': { integrity: 'x' } },
      workspace: { dependencies: ['npm:chalk@5'] },
    });
    expect(rows(parseNpmLockfile('deno.lock', v4))).toEqual(['deno.lock|chalk@5.3.0|direct|runtime', 'deno.lock|x@1.0.0|transitive|runtime']);
    const v3 = JSON.stringify({
      version: '3',
      packages: { specifiers: { 'npm:chalk@5': 'npm:chalk@5.3.0' }, npm: { 'chalk@5.3.0': { integrity: 'c', dependencies: {} } } },
      remote: { 'https://deno.land/std@0.200.0/http/server.ts': 'abc' },
      workspace: { dependencies: ['npm:chalk@5'] },
    });
    expect(rows(parseNpmLockfile('deno.lock', v3))).toEqual(['deno.lock|chalk@5.3.0|direct|runtime']);
  });

  it('parseNpmManifest (adapter.parseManifest) gives the direct imports with their constraints', () => {
    expect(parseNpmManifest('deno.lock', DENO_V5).map((d) => `${d.manifestPath}|${d.name}@${d.resolved}|${d.constraint}`)).toEqual([
      'deno.lock|a@1.0.0|1',
      'packages/x/deno.json|b@2.1.0|^2',
      'packages/plugin-vite/deno.json|qs@6.14.0|^6.14.0',
      'deno.lock|vite@7.3.1|^7.1.4',
      'packages/x/deno.json|vite@7.3.1|^7.1.4',
    ]);
  });

  it('rejects JSON that is not a deno lockfile', () => {
    expect(() => parseNpmLockfile('deno.lock', '{"npm": {}}')).toThrow(ManifestParseError);
    expect(() => parseNpmLockfile('deno.lock', 'not json')).toThrow(ManifestParseError);
  });
});

// ---------------------------------------------------------------- bun.lockb
/** hono v4.6.0 `benchmarks/query-param` (MIT): bun.lockb next to an in-sync package-lock.json, the ground truth. */
const LOCKB = readFileSync(fxPath('hono-query-param.bun.lockb'));
const GROUND_TRUTH = readFileSync(fxPath('hono-query-param.package-lock.json'), 'utf8');

describe('bun.lockb (binary; dogfood hono: silently ignored before)', () => {
  it('decodes the same packages, direct flags and scopes as the sibling package-lock.json, without running bun', () => {
    const fromLockb = parseNpmLockfile('benchmarks/query-param/bun.lockb', LOCKB);
    const truth = parseNpmLockfile('benchmarks/query-param/package-lock.json', GROUND_TRUTH);
    const strip = (ds: LockfileDeclaration[]) => rows(ds).map((r) => r.replace(/^benchmarks\/query-param\/[^|]+/, 'LOCK'));
    expect(fromLockb).toHaveLength(35);
    expect(strip(fromLockb)).toEqual(strip(truth));
    expect(rows(fromLockb.filter((d) => d.direct))).toEqual([
      'benchmarks/query-param/bun.lockb|fast-querystring@1.1.1|direct|runtime',
      'benchmarks/query-param/bun.lockb|mitata@0.1.6|direct|runtime',
      'benchmarks/query-param/bun.lockb|tsx@3.12.6|direct|development',
    ]);
    expect(fromLockb.find((d) => d.name === 'tsx')!.constraint).toBe('^3.12.2');
  });

  it('accepts the bytes as a latin1 string; refuses a UTF-8-decoded copy (its bytes are lost)', () => {
    expect(parseNpmLockfile('bun.lockb', LOCKB.toString('latin1'))).toEqual(parseNpmLockfile('bun.lockb', LOCKB));
    expect(() => parseNpmLockfile('bun.lockb', LOCKB.toString('utf8'))).toThrow(/binary/);
  });

  it('anything unexpected is a ManifestParseError (a named gap), never a guess', () => {
    const corrupt = (mutate: (b: Buffer) => void) => { const b = Buffer.from(LOCKB); mutate(b); return b; };
    expect(() => parseNpmLockfile('bun.lockb', Buffer.from('#!/usr/bin/env bun\nnot a lockfile'))).toThrow(ManifestParseError);
    expect(() => parseNpmLockfile('bun.lockb', corrupt((b) => b.writeUInt32LE(9, 42)))).toThrow(/format version 9/);
    expect(() => parseNpmLockfile('bun.lockb', LOCKB.subarray(0, 4000))).toThrow(ManifestParseError);
    // Package count that does not match the table size (another Bun layout).
    expect(() => parseNpmLockfile('bun.lockb', corrupt((b) => b.writeBigUInt64LE(37n, 86)))).toThrow(/package table/);
  });

  it('is listed as an npm lockfile name and exposed through NpmAdapter.parseLockfile', () => {
    expect(NPM_LOCKFILE_NAMES.has('bun.lockb')).toBe(true);
    expect(NPM_LOCKFILE_NAMES.has('deno.lock')).toBe(true);
    const a = new NpmAdapter(new RecordedHttpClient({}), new SimpleSemverScheme('npm'));
    expect(a.parseLockfile('bun.lockb', LOCKB)).toHaveLength(35);
  });
});

// ---------------------------------------------------------------- upgrade selection with non-SemVer bounds
/** node-semver-like strictness: "13.0" is not a version, and isAffected throws on such bounds (like @cvecatcher/matching). */
class StrictSemver extends SimpleSemverScheme {
  constructor() { super('npm'); }
  override isValid(v: string) { return /^\d+\.\d+\.\d+$/.test(v); }
  override isAffected(version: string, affected: AffectedRange) {
    for (const r of affected.ranges) for (const e of r.events) for (const v of Object.values(e)) {
      if (v !== '0' && v !== '*' && !this.isValid(v)) throw new Error(`invalid npm version: "${v}"`);
    }
    return super.isAffected(version, affected);
  }
}

describe('upgrade selection tolerates non-SemVer bounds (dogfood metabase: next@15.5.9 "invalid npm version: 13.0")', () => {
  const scheme = new StrictSemver();
  const versions: PackageVersion[] = ['13.5.0', '14.2.0', '15.5.9', '15.5.10', '15.5.12', '16.0.0'].map((version) => ({ version }));
  const advisory = (ranges: AffectedRange['ranges']): Advisory => ({
    id: 'GHSA-next', aliases: [], summary: 's', details: '', published: '2026-01-01T00:00:00Z', modified: '2026-01-01T00:00:00Z', references: [],
    affected: [{ ecosystem: 'npm', packageName: 'next', ranges }],
  } as unknown as Advisory);
  const run = (a: Advisory, others: Advisory[] = []) => computeMinimalSafeUpgrade(scheme, versions,
    { packageName: 'next', currentVersion: '15.5.9', constraint: '^15.0.0', advisory: a, otherAdvisories: others, now: '2026-11-28T00:00:00Z' },
    (r, n) => r.packageName === n);

  it('coerces a partial bound ("13.0" -> "13.0.0") instead of throwing', () => {
    const a = advisory([{ type: 'SEMVER', events: [{ introduced: '13.0' }, { fixed: '15.5.10' }] }]);
    expect(() => scheme.isAffected('15.5.9', a.affected[0]!)).toThrow(/13\.0/);
    expect(run(a)).toMatchObject({ targetVersion: '15.5.10', fixedVersions: ['15.5.10', '15.5.12', '16.0.0'], bump: 'patch' });
  });

  it('drops only the range whose bound cannot be read; the other ranges still decide', () => {
    const a = advisory([
      { type: 'ECOSYSTEM', events: [{ introduced: 'canary-2024' }, { fixed: '16.0.0' }] },
      { type: 'SEMVER', events: [{ introduced: '15.0.0' }, { fixed: '15.5.12' }] },
    ]);
    expect(run(a)).toMatchObject({ targetVersion: '15.5.12', fixedVersions: ['15.5.12', '16.0.0'] });
    expect(evaluableRanges(scheme, a.affected[0]!)).toHaveLength(1);
  });

  it('non-SemVer bounds in other advisories no longer fail the remaining-advisories check', () => {
    const main = advisory([{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '15.5.10' }] }]);
    const other = { ...advisory([{ type: 'SEMVER', events: [{ introduced: '15.5' }, { fixed: '15.5.12' }] }]), id: 'GHSA-other' } as Advisory;
    expect(run(main, [other])).toMatchObject({ targetVersion: '15.5.12', remainingAdvisories: [] });
  });

  it('explicit versions lists and GIT ranges are handled as before', () => {
    const a = { ...advisory([{ type: 'GIT', events: [{ introduced: 'abc' }] }]) } as Advisory;
    a.affected[0]!.versions = ['15.5.9', '15.5.10'];
    expect(run(a)).toMatchObject({ targetVersion: '15.5.12' });
  });
});
