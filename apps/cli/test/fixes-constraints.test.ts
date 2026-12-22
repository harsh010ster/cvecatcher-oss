/**
 * The CLI fix lookup uses each direct dependency's DECLARED constraint (read from the manifest beside the asset's
 * lockfile with the real ecosystem adapters' parseManifest), so `withinConstraint` is real. Real adapters and schemes;
 * registry version lists are given inline (listVersions is stubbed, no network).
 */
import { describe, expect, it } from 'vitest';
import type { Advisory, Asset, Ecosystem, EcosystemAdapter, MatchCandidate, PackageVersion } from '@cvecatcher/contracts';
import { sampleAsset, T } from '@cvecatcher/contracts/fakes';
import { createEcosystemAdapters } from '@cvecatcher/ecosystems';
import { GenericVersionScheme, createSchemeRegistry } from '@cvecatcher/matching';
import { constraintResolver, declaredConstraintLookup, declaredConstraints, isLockfilePath, isVersionConstraint, lookupFixes } from '../src/fixes.js';

const NOW = '2026-11-29T00:00:00.000Z';
const schemes = createSchemeRegistry();
const real = createEcosystemAdapters({
  http: { request: async () => ({ status: 404, headers: {}, body: new Uint8Array() }) },
  scheme: (e) => (schemes.has(e) ? schemes.get(e) : new GenericVersionScheme(e)),
});

/** The real adapter with a fixed version list (minimalSafeUpgrade reads versions through this.listVersions). */
function adapterWith(eco: Ecosystem, versions: Record<string, string[]>): EcosystemAdapter {
  const view = Object.create(real[eco as 'npm']) as EcosystemAdapter;
  view.listVersions = async (name: string): Promise<PackageVersion[]> => (versions[name] ?? []).map((version) => ({ version }));
  return view;
}

const advisory = (eco: Ecosystem, packageName: string, fixed: string, introduced = '0'): Advisory => ({
  id: `ADV-${eco}-${packageName}`, aliases: [], sources: ['osv'], summary: 'x', published: NOW, modified: NOW, cvss: [], references: [],
  affected: [{ ecosystem: eco, packageName, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced }, { fixed }] }] }],
});

interface Case {
  eco: Ecosystem;
  name: string;
  version: string;
  /** Asset's manifest path (usually the lockfile). */
  at: string;
  files: Record<string, string>;
  versions: string[];
  fixed: string;
  introduced?: string;
}

async function run(c: Case) {
  const asset = sampleAsset(c.name, c.version, c.eco, { location: { targetId: 't', manifestPath: c.at, direct: true } });
  const adapter = adapterWith(c.eco, { [c.name]: c.versions });
  const reads: string[] = [];
  const constraintFor = await declaredConstraints({
    assets: [asset], adapters: { [c.eco]: adapter },
    readFile: async (p) => { reads.push(p); return c.files[p] ?? null; },
  });
  const adv = advisory(c.eco, c.name, c.fixed, c.introduced);
  const match: MatchCandidate = { tenantId: T, advisoryId: adv.id, asset, matchedBy: 'name+ecosystem', affectedIndex: 0 };
  const [fix] = await lookupFixes({ matches: [match], advisories: new Map([[adv.id, adv]]), adapters: { [c.eco]: adapter }, now: NOW, log: () => {}, constraintFor, schemes });
  return { constraint: constraintFor(asset), fix, reads };
}

describe('npm: caret, tilde and x-ranges from package.json beside the lockfile', () => {
  const pkg = JSON.stringify({ dependencies: { lodash: '^4.17.0', semver: '~7.5.0', minimist: '1.x' }, devDependencies: { local: 'workspace:*' } });
  const files = { 'web/package.json': pkg };
  it('caret: the fix inside the major is within the constraint', async () => {
    const r = await run({ eco: 'npm', name: 'lodash', version: '4.17.20', at: 'web/pnpm-lock.yaml', files, versions: ['4.17.20', '4.17.21', '5.0.0'], fixed: '4.17.21' });
    expect(r.constraint).toBe('^4.17.0');
    expect(r.fix).toMatchObject({ targetVersion: '4.17.21', withinConstraint: true });
    expect(r.reads).toEqual(['package.json', 'web/package.json']); // web/ and the root fallback; never the lockfile itself
  });
  it('tilde: a fix in the next minor is outside the constraint (the manifest must be edited)', async () => {
    const r = await run({ eco: 'npm', name: 'semver', version: '7.5.2', at: 'web/pnpm-lock.yaml', files, versions: ['7.5.2', '7.5.4', '7.6.0'], fixed: '7.6.0' });
    expect(r.fix).toMatchObject({ targetVersion: '7.6.0', withinConstraint: false });
  });
  it('tilde: a fixed patch inside it is preferred and within', async () => {
    const r = await run({ eco: 'npm', name: 'semver', version: '7.5.2', at: 'web/pnpm-lock.yaml', files, versions: ['7.5.2', '7.5.4', '7.6.0'], fixed: '7.5.4' });
    expect(r.fix).toMatchObject({ targetVersion: '7.5.4', withinConstraint: true });
  });
  it('x-range: 1.x accepts the fixed minor', async () => {
    const r = await run({ eco: 'npm', name: 'minimist', version: '1.2.5', at: 'web/pnpm-lock.yaml', files, versions: ['1.2.5', '1.2.6', '2.0.0'], fixed: '1.2.6' });
    expect(r).toMatchObject({ constraint: '1.x', fix: { targetVersion: '1.2.6', withinConstraint: true } });
  });
  it('a spec that is not a version range (workspace:*) never constrains', async () => {
    const r = await run({ eco: 'npm', name: 'local', version: '1.0.0', at: 'web/pnpm-lock.yaml', files, versions: ['1.0.0', '1.0.1'], fixed: '1.0.1' });
    expect(r.constraint).toBe('workspace:*');
    expect(r.fix).toMatchObject({ targetVersion: '1.0.1', withinConstraint: true }); // "no constraint known", as before
  });
});

describe('PyPI: ~=, == and compiled requirements', () => {
  it('~= in pyproject.toml (name normalised: Django == django)', async () => {
    const files = { 'pyproject.toml': '[project]\nname = "app"\ndependencies = ["Django~=4.2.0"]\n' };
    const r = await run({ eco: 'pypi', name: 'django', version: '4.2.5', at: 'poetry.lock', files, versions: ['4.2.5', '4.2.8', '5.0.0'], fixed: '4.2.8' });
    expect(r).toMatchObject({ constraint: '~=4.2.0', fix: { targetVersion: '4.2.8', withinConstraint: true } });
  });
  it('~= excludes the next minor', async () => {
    const files = { 'requirements.txt': 'django~=4.2.0\n' };
    const r = await run({ eco: 'pypi', name: 'django', version: '4.2.5', at: 'requirements.txt', files, versions: ['4.2.5', '4.3.0'], fixed: '4.3.0' });
    expect(r.fix).toMatchObject({ targetVersion: '4.3.0', withinConstraint: false });
  });
  it('compiled requirements (== with hashes): every upgrade edits the pin', async () => {
    const files = { 'requirements.txt': 'requests==2.31.0 \\\n    --hash=sha256:58cd2187c01e70e6e26505bca751777aa9f2ee0b7f4300988b709f44e013003f\n' };
    const r = await run({ eco: 'pypi', name: 'requests', version: '2.31.0', at: 'requirements.txt', files, versions: ['2.31.0', '2.32.0'], fixed: '2.32.0' });
    expect(r).toMatchObject({ constraint: '==2.31.0', fix: { targetVersion: '2.32.0', withinConstraint: false } });
  });
});

describe('Cargo: a bare version is a caret requirement', () => {
  const files = { 'Cargo.toml': '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nserde = "1.0.100"\n' };
  it('1.0.100 accepts 1.0.150', async () => {
    const r = await run({ eco: 'cargo', name: 'serde', version: '1.0.120', at: 'Cargo.lock', files, versions: ['1.0.120', '1.0.150', '2.0.0'], fixed: '1.0.150' });
    expect(r).toMatchObject({ constraint: '1.0.100', fix: { targetVersion: '1.0.150', withinConstraint: true } });
  });
  it('but not 2.0.0', async () => {
    const r = await run({ eco: 'cargo', name: 'serde', version: '1.0.120', at: 'Cargo.lock', files, versions: ['1.0.120', '2.0.0'], fixed: '2.0.0' });
    expect(r.fix).toMatchObject({ targetVersion: '2.0.0', withinConstraint: false });
  });
});

describe('Composer: composer.json beside composer.lock', () => {
  const files = { 'composer.json': JSON.stringify({ require: { 'laravel/framework': '^9.0' } }) };
  it('^9.0 accepts 9.52.16, not 10.x', async () => {
    const a = await run({ eco: 'composer', name: 'laravel/framework', version: '9.52.0', at: 'composer.lock', files, versions: ['9.52.0', '9.52.16', '10.0.0'], fixed: '9.52.16' });
    expect(a).toMatchObject({ constraint: '^9.0', fix: { targetVersion: '9.52.16', withinConstraint: true } });
    const b = await run({ eco: 'composer', name: 'laravel/framework', version: '9.52.0', at: 'composer.lock', files, versions: ['9.52.0', '10.0.0'], fixed: '10.0.0' });
    expect(b.fix).toMatchObject({ targetVersion: '10.0.0', withinConstraint: false });
  });
});

describe('RubyGems: ~> in the Gemfile', () => {
  const files = { Gemfile: "source 'https://rubygems.org'\ngem 'rails', '~> 7.0.4'\n" };
  it('~> 7.0.4 accepts 7.0.8, not 7.1.0', async () => {
    const a = await run({ eco: 'rubygems', name: 'rails', version: '7.0.4', at: 'Gemfile.lock', files, versions: ['7.0.4', '7.0.8', '7.1.0'], fixed: '7.0.8' });
    expect(a).toMatchObject({ constraint: '~> 7.0.4', fix: { targetVersion: '7.0.8', withinConstraint: true } });
    const b = await run({ eco: 'rubygems', name: 'rails', version: '7.0.4', at: 'Gemfile.lock', files, versions: ['7.0.4', '7.1.0'], fixed: '7.1.0' });
    expect(b.fix).toMatchObject({ targetVersion: '7.1.0', withinConstraint: false });
  });
});

describe('Maven: exact versions and ranges in pom.xml', () => {
  const pom = '<project><dependencies>' +
    '<dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.33</version></dependency>' +
    '<dependency><groupId>com.example</groupId><artifactId>lib</artifactId><version>[1.0,2.0)</version></dependency>' +
    '</dependencies></project>';
  it('an exact version: any upgrade edits the pom', async () => {
    const r = await run({ eco: 'maven', name: 'org.yaml:snakeyaml', version: '1.33', at: 'pom.xml', files: { 'pom.xml': pom }, versions: ['1.33', '2.0'], fixed: '2.0' });
    expect(r).toMatchObject({ constraint: '1.33', fix: { targetVersion: '2.0', withinConstraint: false } });
  });
  it('a range: a fix inside it is within', async () => {
    const r = await run({ eco: 'maven', name: 'com.example:lib', version: '1.2', at: 'pom.xml', files: { 'pom.xml': pom }, versions: ['1.2', '1.5', '2.0'], fixed: '1.5' });
    expect(r).toMatchObject({ constraint: '[1.0,2.0)', fix: { targetVersion: '1.5', withinConstraint: true } });
  });
});

describe('declaredConstraints / declaredConstraintLookup', () => {
  it('transitive assets and other ecosystems never get a constraint; files are read once', async () => {
    const npmAsset = (name: string, direct: boolean): Asset => sampleAsset(name, '1.0.0', 'npm', { location: { targetId: 't', manifestPath: 'pnpm-lock.yaml', direct } });
    const pyAsset = sampleAsset('six', '1.0.0', 'pypi', { location: { targetId: 't', manifestPath: 'requirements.txt', direct: true } });
    const reads: string[] = [];
    const files: Record<string, string> = { 'package.json': JSON.stringify({ dependencies: { six: '^1.0.0', a: '^1.0.0' } }), 'requirements.txt': 'six==1.0.0\n' };
    const lookup = await declaredConstraints({
      assets: [npmAsset('a', true), npmAsset('a', false), npmAsset('six', true), pyAsset],
      adapters: { npm: real.npm, pypi: real.pypi },
      readFile: async (p) => { reads.push(p); return files[p] ?? null; },
    });
    expect(lookup(npmAsset('a', true))).toBe('^1.0.0');
    expect(lookup(npmAsset('a', false))).toBeUndefined();
    expect(lookup(npmAsset('six', true))).toBe('^1.0.0');
    expect(lookup(pyAsset)).toBe('==1.0.0');
    expect(reads.sort()).toEqual(['Pipfile', 'package.json', 'pyproject.toml', 'requirements.in', 'requirements.txt']);
  });

  it('an unparseable manifest contributes nothing and is reported', async () => {
    const logs: string[] = [];
    const asset = sampleAsset('a', '1.0.0', 'npm', { location: { targetId: 't', manifestPath: 'package-lock.json', direct: true } });
    const lookup = await declaredConstraints({ assets: [asset], adapters: { npm: real.npm }, readFile: async () => '{ not json', log: (m) => logs.push(m) });
    expect(lookup(asset)).toBeUndefined();
    expect(logs).toEqual(['  declared constraints: could not parse package.json (ManifestParseError)']);
  });

  it('an ecosystem-scoped lookup ignores assets of other ecosystems', () => {
    const lookup = declaredConstraintLookup([{ name: 'Django', constraint: '~=4.2', direct: true, manifestPath: 'pyproject.toml' }], 'pypi');
    expect(lookup(sampleAsset('django', '4.2.1', 'pypi', { location: { targetId: 't', manifestPath: 'poetry.lock', direct: true } }))).toBe('~=4.2');
    expect(lookup(sampleAsset('django', '4.2.1', 'npm', { location: { targetId: 't', manifestPath: 'package-lock.json', direct: true } }))).toBeUndefined();
  });

  it('specs that name no version are not constraints; ranges (also ones excluding the installed version) are', () => {
    for (const c of ['workspace:*', 'npm:string-width@4.2.3', 'file:../lib', 'git+https://github.com/a/b.git', 'github:a/b', 'a/b#main', 'latest', 'next', 'LATEST', 'dev-main', '${snakeyaml.version}', './vendor/x', ''])
      expect([c, isVersionConstraint(c)]).toEqual([c, false]);
    for (const c of ['^4.17.0', '~7.5.0', '1.x', '*', '>=1.0 <2', '~=4.2.0', '==2.31.0', '1.0.100', '~> 7.0.4', '[1.0,2.0)', '1.33', 'v1.2.3', '>= 1.13, < 2', '^9.0 || ^10.0'])
      expect([c, isVersionConstraint(c)]).toEqual([c, true]);
  });

  it('lockfiles are recognised', () => {
    for (const p of ['pnpm-lock.yaml', 'web/yarn.lock', 'Cargo.lock', 'composer.lock', 'Gemfile.lock', 'poetry.lock', 'mix.lock', 'gradle.lockfile', 'a/packages.lock.json']) expect(isLockfilePath(p)).toBe(true);
    for (const p of ['package.json', 'requirements.txt', 'pom.xml', 'Cargo.toml']) expect(isLockfilePath(p)).toBe(false);
  });

  it('an adapter that throws on the constraint still gets a fix (retried without it)', async () => {
    const asset = sampleAsset('x', '1.0.0', 'npm', { location: { targetId: 't', manifestPath: 'package-lock.json', direct: true } });
    const adv = advisory('npm', 'x', '1.0.1');
    const seen: (string | undefined)[] = [];
    const adapter = { ...real.npm, key: 'npm', minimalSafeUpgrade: async (i: { constraint?: string }) => {
      seen.push(i.constraint);
      if (i.constraint) throw new Error('cannot read constraint');
      return { currentVersion: '1.0.0', targetVersion: '1.0.1', bump: 'patch', fixedVersions: ['1.0.1'], remainingAdvisories: [], withinConstraint: true, foundAt: NOW };
    } } as unknown as EcosystemAdapter;
    const [fix] = await lookupFixes({
      matches: [{ tenantId: T, advisoryId: adv.id, asset, matchedBy: 'name+ecosystem', affectedIndex: 0 }], advisories: new Map([[adv.id, adv]]),
      adapters: { npm: adapter }, now: NOW, log: () => {}, constraintFor: () => '^1.0.0',
    });
    expect(fix?.targetVersion).toBe('1.0.1');
    expect(seen).toEqual(['^1.0.0', undefined]);
  });
});

describe('workspaces (integrator answer 2): the member manifest, else the root; ambiguity is unknown', () => {
  const at = (manifestPath: string, name = 'vite', direct = true): Asset => sampleAsset(name, '5.4.21', 'npm', { location: { targetId: 't', manifestPath, direct } });
  const decls = [
    { name: 'vite', constraint: '^5.0.0', direct: true, manifestPath: 'package.json' },
    { name: 'vite', constraint: '^5.4.0', direct: true, manifestPath: 'apps/web/package.json' },
    { name: 'react', constraint: '^18.2.0', direct: true, manifestPath: 'apps/web/package.json' },
    { name: 'react', constraint: '^17.0.0', direct: true, manifestPath: 'apps/legacy/package.json' },
    { name: 'zod', constraint: '^3.22.0', direct: true, manifestPath: 'apps/web/package.json' },
    { name: 'zod', constraint: '^3.22.0', direct: true, manifestPath: 'apps/api/package.json' },
  ];
  const resolve = constraintResolver(decls, 'npm');

  it('a member asset takes its own package.json, never the root one', () => {
    expect(resolve(at('apps/web/package.json'))).toEqual({ constraint: '^5.4.0' });
  });
  it('a member that does not declare the package falls back to the root manifest', () => {
    expect(resolve(at('apps/api/package.json'))).toEqual({ constraint: '^5.0.0' });
    expect(resolve(at('apps/api/package.json', 'left-pad'))).toEqual({});
  });
  it('a root-lockfile asset the root does not declare: members that agree decide, members that differ are ambiguous', () => {
    expect(resolve(at('pnpm-lock.yaml', 'zod'))).toEqual({ constraint: '^3.22.0' });
    expect(resolve(at('pnpm-lock.yaml', 'react'))).toEqual({ ambiguous: true });
    expect(resolve(at('pnpm-lock.yaml', 'react', false))).toEqual({});
    expect(declaredConstraintLookup(decls, 'npm')(at('pnpm-lock.yaml', 'react'))).toBeUndefined();
  });

  it('an ambiguous constraint makes withinConstraint unknown (reported false, constraintUnknown), never a guess', async () => {
    const asset = at('pnpm-lock.yaml', 'react');
    const adv = advisory('npm', 'react', '18.2.1');
    const adapter = adapterWith('npm', { react: ['18.2.0', '18.2.1'] });
    const files: Record<string, string> = {
      'package.json': JSON.stringify({ name: 'root', private: true }),
      'apps/web/package.json': JSON.stringify({ dependencies: { react: '^18.2.0' } }),
      'apps/legacy/package.json': JSON.stringify({ dependencies: { react: '^17.0.0' } }),
    };
    const members = ['apps/web/package.json', 'apps/legacy/package.json'].map((p) => sampleAsset('left-pad', '1.0.0', 'npm', { location: { targetId: 't', manifestPath: p, direct: true } }));
    const lookup = await declaredConstraints({ assets: [asset, ...members], adapters: { npm: adapter }, readFile: async (p) => files[p] ?? null });
    expect(lookup.resolve(asset)).toEqual({ ambiguous: true });
    const match: MatchCandidate = { tenantId: T, advisoryId: adv.id, asset: { ...asset, version: '18.2.0' }, matchedBy: 'name+ecosystem', affectedIndex: 0 };
    const [fix] = await lookupFixes({ matches: [match], advisories: new Map([[adv.id, adv]]), adapters: { npm: adapter }, now: NOW, log: () => {}, constraintFor: lookup, constraintAmbiguous: lookup.ambiguous, schemes });
    expect(fix).toMatchObject({ targetVersion: '18.2.1', withinConstraint: false, constraintUnknown: true });
  });
});
