import { describe, expect, it } from 'vitest';
import type { PackageVersion } from '@cvecatcher/contracts';
import {
  lockedVersions,
  parentChains,
  parseLockfileGraph,
  parseNpmLockGraph,
  parsePnpmLockGraph,
  selectParentVersion,
  splitPnpmKey,
  type DependencyRanges,
  type ParentMetadata,
  type Rejection,
} from '../../src/index.js';
import { mavenScheme, npmScheme } from './helpers.js';

const PNPM_V9 = `lockfileVersion: '9.0'

importers:

  .:
    devDependencies:
      app-kit:
        specifier: ^1.0.0
        version: 1.0.0
  packages/a:
    dependencies:
      '@scope/util':
        specifier: workspace:*
        version: link:../util
      other:
        specifier: ~2.0.0
        version: 2.0.1(peer@1.0.0)

packages:

  app-kit@1.0.0:
    resolution: {integrity: sha512-x}

snapshots:

  app-kit@1.0.0:
    dependencies:
      mid: 3.0.0
      'leaf-alias': leaf@1.2.0

  mid@3.0.0:
    dependencies:
      leaf: 1.2.0
    optionalDependencies:
      fsevents: 2.3.3

  leaf@1.2.0: {}

  fsevents@2.3.3:
    optional: true

  other@2.0.1(peer@1.0.0):
    dependencies:
      peer: 1.0.0

  peer@1.0.0: {}
`;

const PNPM_V6 = `lockfileVersion: '6.0'

dependencies:
  app-kit:
    specifier: ^1.0.0
    version: 1.0.0

packages:

  /app-kit@1.0.0:
    resolution: {integrity: sha512-x}
    dependencies:
      leaf: 1.2.0
    dev: false

  /leaf@1.2.0:
    resolution: {integrity: sha512-y}
    dev: false
`;

const NPM_V3 = JSON.stringify({
  lockfileVersion: 3,
  packages: {
    '': { name: 'root', devDependencies: { 'app-kit': '^1.0.0' }, dependencies: { other: '^2.0.0' } },
    'node_modules/app-kit': { version: '1.0.0', dependencies: { leaf: '^1.0.0' } },
    'node_modules/leaf': { version: '1.5.0' },
    'node_modules/other': { version: '2.0.0', dependencies: { leaf: '^1.2.0' } },
    'node_modules/other/node_modules/leaf': { version: '1.2.0' },
  },
});

describe('lockfile graphs', () => {
  it('splits pnpm keys (scoped, peer suffix, v6 slash)', () => {
    expect(splitPnpmKey('@vitest/mocker@2.1.9(vite@5.4.21(@types/node@22.20.7))')).toEqual({ name: '@vitest/mocker', version: '2.1.9' });
    expect(splitPnpmKey('/leaf@1.2.0')).toEqual({ name: 'leaf', version: '1.2.0' });
    expect(splitPnpmKey('nope')).toBeNull();
  });

  it('pnpm v9: importers, snapshots, aliases, optional deps; links skipped', () => {
    const g = parsePnpmLockGraph(PNPM_V9);
    expect(g.directs.map((d) => `${d.importer}:${d.name}@${d.version}:${d.specifier}`)).toEqual(['.:app-kit@1.0.0:^1.0.0', 'packages/a:other@2.0.1:~2.0.0']);
    expect(g.nodes.get('app-kit@1.0.0')?.deps).toEqual(['leaf@1.2.0', 'mid@3.0.0']);
    expect(g.nodes.get('mid@3.0.0')?.deps).toEqual(['fsevents@2.3.3', 'leaf@1.2.0']);
    const chains = parentChains(g, 'leaf', '1.2.0').map((c) => `${c.direct.name}>${c.path.join('>')}`);
    expect(chains).toEqual(['app-kit>leaf', 'app-kit>mid>leaf']);
    expect(parentChains(g, 'peer', '1.0.0').map((c) => c.direct.name)).toEqual(['other']);
    expect(parentChains(g, 'leaf', '9.9.9')).toEqual([]);
  });

  it('pnpm v6 without importers', () => {
    const g = parsePnpmLockGraph(PNPM_V6);
    expect(g.directs.map((d) => d.name)).toEqual(['app-kit']);
    expect(parentChains(g, 'leaf', '1.2.0').map((c) => c.direct.name)).toEqual(['app-kit']);
  });

  it('package-lock v3: node resolution of nested copies', () => {
    const g = parseNpmLockGraph(NPM_V3);
    expect(parentChains(g, 'leaf', '1.2.0').map((c) => c.direct.name)).toEqual(['other']);
    expect(parentChains(g, 'leaf', '1.5.0').map((c) => c.direct.name)).toEqual(['app-kit']);
    expect(lockedVersions(g, 'leaf')).toEqual(['1.2.0', '1.5.0']);
    expect(parseLockfileGraph('a/package-lock.json', NPM_V3)?.directs).toHaveLength(2);
    expect(parseLockfileGraph('requirements.txt', '')).toBeNull();
  });

  it('is deterministic', () => {
    expect(JSON.stringify(parentChains(parsePnpmLockGraph(PNPM_V9), 'leaf', '1.2.0'))).toBe(JSON.stringify(parentChains(parsePnpmLockGraph(PNPM_V9), 'leaf', '1.2.0')));
  });
});

// ---------------------------------------------------------------- selection

function meta(ranges: Record<string, Record<string, DependencyRanges>>, versions: Record<string, string[]>): ParentMetadata & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    async versions(name) {
      return (versions[name] ?? []).map((version): PackageVersion => ({ version }));
    },
    async dependencies(name, version) {
      calls.push(`${name}@${version}`);
      return ranges[name]?.[version] ?? null;
    },
  };
}

const vulnerableBelow = (fixed: string) => (v: string) => npmScheme.compare(v, fixed) < 0;

describe('selectParentVersion (ranges)', () => {
  const versions = { kit: ['1.0.0', '1.1.0', '1.2.0', '2.0.0-rc.1', '2.0.0'], leaf: ['1.0.0', '1.2.0', '1.3.0', '2.0.0'], mid: ['3.0.0', '3.1.0'] };

  it('rejects a parent whose range still accepts the locked vulnerable version, then takes the first safe one', async () => {
    const m = meta({ kit: { '1.1.0': { leaf: '^1.0.0' }, '1.2.0': { leaf: '^1.3.0' }, '2.0.0': { leaf: '^2.0.0' } } }, versions);
    const rejected: Rejection[] = [];
    const sel = await selectParentVersion(
      { scheme: npmScheme, parent: { name: 'kit', currentVersions: ['1.0.0'] }, paths: [['leaf']], vulnerableName: 'leaf', isVulnerable: vulnerableBelow('1.3.0'), locked: new Map([['leaf', ['1.2.0']]]), parentVersions: (versions.kit).map((version) => ({ version })), metadata: m },
      rejected,
    );
    expect(sel).toEqual({ version: '1.2.0', strict: true, tried: 3 });
    expect(rejected).toEqual([{ version: '1.1.0', reason: 'kit@1.1.0 still accepts locked leaf@1.2.0' }]);
  });

  it('accepts a non-strict range when fresh resolution is safe and reports strict=false', async () => {
    const m = meta({ kit: { '1.1.0': { leaf: '>=1.0.0 <3' } } }, versions);
    const sel = await selectParentVersion({ scheme: npmScheme, parent: { name: 'kit', currentVersions: ['1.0.0'] }, paths: [['leaf']], vulnerableName: 'leaf', isVulnerable: vulnerableBelow('1.3.0'), locked: new Map([['leaf', ['0.9.0']]]), parentVersions: [{ version: '1.1.0' }], metadata: m });
    expect(sel).toEqual({ version: '1.1.0', strict: false, tried: 1 });
  });

  it('rejects when the highest satisfying version is itself vulnerable', async () => {
    const m = meta({ kit: { '1.1.0': { leaf: '~1.2.0' } } }, versions);
    const rejected: Rejection[] = [];
    expect(await selectParentVersion({ scheme: npmScheme, parent: { name: 'kit', currentVersions: ['1.0.0'] }, paths: [['leaf']], vulnerableName: 'leaf', isVulnerable: vulnerableBelow('1.3.0'), locked: new Map(), parentVersions: [{ version: '1.1.0' }], metadata: m }, rejected)).toBeNull();
    expect(rejected[0]?.reason).toBe('leaf@1.2.0 (highest for ~1.2.0) is vulnerable');
  });

  it('follows intermediates through BOTH the locked and the newest version', async () => {
    // kit 1.1.0 -> mid ^3.0.0; locked mid 3.0.0 still pins the vulnerable leaf, mid 3.1.0 would not.
    const m = meta({ kit: { '1.1.0': { mid: '^3.0.0' }, '1.2.0': { mid: '^3.1.0' } }, mid: { '3.0.0': { leaf: '1.2.0' }, '3.1.0': { leaf: '^1.3.0' } } }, versions);
    const sel = await selectParentVersion({ scheme: npmScheme, parent: { name: 'kit', currentVersions: ['1.0.0'] }, paths: [['mid', 'leaf']], vulnerableName: 'leaf', isVulnerable: vulnerableBelow('1.3.0'), locked: new Map([['mid', ['3.0.0']], ['leaf', ['1.2.0']]]), parentVersions: versions.kit.map((version) => ({ version })), metadata: m });
    expect(sel?.version).toBe('1.2.0');
  });

  it('a dropped dependency fixes the chain; prereleases and versions <= current are skipped', async () => {
    const m = meta({ kit: { '2.0.0': {} } }, versions);
    const sel = await selectParentVersion({ scheme: npmScheme, parent: { name: 'kit', currentVersions: ['1.2.0', '1.0.0'] }, paths: [['leaf']], vulnerableName: 'leaf', isVulnerable: () => true, locked: new Map(), parentVersions: versions.kit.map((version) => ({ version })), metadata: m });
    expect(sel?.version).toBe('2.0.0');
    expect(m.calls).toEqual(['kit@2.0.0']);
  });

  it('bounds the number of candidates', async () => {
    const m = meta({}, versions);
    const many = Array.from({ length: 200 }, (_, i) => ({ version: `1.${i + 1}.0` }));
    expect(await selectParentVersion({ scheme: npmScheme, parent: { name: 'kit', currentVersions: ['1.0.0'] }, paths: [['leaf']], vulnerableName: 'leaf', isVulnerable: () => true, locked: new Map(), parentVersions: many, metadata: m, maxCandidates: 5 })).toBeNull();
    expect(m.calls).toHaveLength(5);
  });
});

describe('selectParentVersion: what the package manager really does', () => {
  it('a REQUIRED peer keeps the installed vulnerable copy (pnpm reuses it whatever the range says)', async () => {
    const m = {
      ...meta({ kit: { '1.1.0': { leaf: '^2.0.0' } } }, versions3),
      requiredPeers: async (_n: string, v: string): Promise<Record<string, string>> => (v === '1.1.0' ? { leaf: '^2.0.0' } : {}),
    };
    const rejected: Rejection[] = [];
    expect(await selectParentVersion({ scheme: npmScheme, parent: { name: 'kit', currentVersions: ['1.0.0'] }, paths: [['leaf']], vulnerableName: 'leaf', isVulnerable: vulnerableBelow('1.3.0'), locked: new Map([['leaf', ['1.2.0']]]), parentVersions: [{ version: '1.1.0' }], metadata: m }, rejected)).toBeNull();
    expect(rejected[0]?.reason).toBe('kit@1.1.0 requires leaf as a peer; the installed leaf@1.2.0 is kept');
  });

  it('target or newer: a later release of the same major that breaks the fix moves the answer up (or to none)', async () => {
    // 1.1.0 fixes, 1.2.0 regresses (peer), 1.3.0 fixes again; 2.0.0 regresses but is another major.
    const ranges = { kit: { '1.1.0': { leaf: '^2.0.0' }, '1.2.0': { leaf: '~1.2.0' }, '1.3.0': { leaf: '^2.0.0' }, '2.0.0': { leaf: '~1.2.0' } } };
    const sel = await selectParentVersion({ scheme: npmScheme, parent: { name: 'kit', currentVersions: ['1.0.0'] }, paths: [['leaf']], vulnerableName: 'leaf', isVulnerable: vulnerableBelow('1.3.0'), locked: new Map(), parentVersions: ['1.1.0', '1.2.0', '1.3.0', '2.0.0'].map((version) => ({ version })), metadata: meta(ranges, versions3) });
    expect(sel?.version).toBe('1.3.0');
  });
});

const versions3 = { leaf: ['1.0.0', '1.2.0', '1.3.0', '2.0.0'] };

describe('selectParentVersion (resolved trees, Maven/BOM)', () => {
  it('takes the lowest parent whose resolved tree has a safe (or no) copy', async () => {
    const trees: Record<string, Map<string, string>> = {
      '1.1': new Map([['g:leaf', '1.0']]),
      '1.2': new Map([['g:leaf', '1.5']]),
    };
    const sel = await selectParentVersion({
      scheme: mavenScheme,
      parent: { name: 'g:kit', currentVersions: ['1.0'] },
      paths: [],
      vulnerableName: 'g:leaf',
      isVulnerable: (v) => v === '1.0',
      locked: new Map(),
      parentVersions: ['1.0', '1.1', '1.2'].map((version) => ({ version })),
      metadata: { versions: async () => [], resolveSubtree: async (_n, v) => trees[v] ?? null },
    });
    expect(sel?.version).toBe('1.2');
  });
});
