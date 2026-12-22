/**
 * Runtime peer conflicts of a parent bump (real PR #51 on dogfood/sandbox: vitest 2.1.9 -> 4.1.12 kept vite 5.4.21,
 * CI failed with no explanation). Recorded npm metadata (fixtures/npm/pr51-packuments.json) and this repo's lockfile as
 * scanned in dogfood D4. Hermetic.
 */
import { describe, expect, it } from 'vitest';
import type { Advisory, AdvisoryStore, Finding } from '@cvecatcher/contracts';
import { sampleAsset, sampleFinding } from '@cvecatcher/contracts/fakes';
import {
  affectedBy, createNpmParentMetadata, findCoUpgrades, parsePnpmLockGraph, planRemediation, rangesFor,
  type CoUpgradeInput, type ParentMetadata, type PlannedFix, type WatchRemediationDeps,
} from '../../src/index.js';
import { advisory, cvecatcherLock, lockDeclaringVite, memoryLogger, npmAdapter, npmScheme, osvAdvisories, PackumentHttp, pr51Packuments } from './helpers.js';

const NOW = '2026-11-28T00:00:00.000Z';
const VITE_PEER = '^6.0.0 || ^7.0.0 || ^8.0.0';

function transitive(name: string, version: string, advisoryId: string): Finding {
  const asset = sampleAsset(name, version, 'npm', { location: { targetId: 'tgt-self', manifestPath: 'pnpm-lock.yaml', direct: false, scope: 'development' } });
  return { ...sampleFinding(asset), advisoryId };
}

/** Advisory store over the recorded OSV records (vite, tinypool, @vitest/mocker). */
const store: Pick<AdvisoryStore, 'query'> = {
  query: async (q) => ('packageName' in q ? osvAdvisories.filter((a) => a.affected.some((r) => r.packageName === q.packageName)) : []),
};

async function plan(name: string, version: string, advisoryId: string, lock = cvecatcherLock) {
  const finding = transitive(name, version, advisoryId);
  const adapter = npmAdapter(pr51Packuments);
  const adv = advisory(advisoryId);
  const fix = await adapter.minimalSafeUpgrade({ packageName: name, currentVersion: version, advisory: adv, otherAdvisories: [], now: NOW });
  const deps: WatchRemediationDeps = { schemes: [npmScheme], metadata: () => createNpmParentMetadata(new PackumentHttp(pr51Packuments)) };
  const log = memoryLogger();
  const planned = (await planRemediation(
    { finding, advisory: adv, adapter, advisories: store, fix, now: NOW, log, readFile: async (p) => (p === 'pnpm-lock.yaml' ? lock : null) },
    deps,
  )) as PlannedFix | null;
  return { planned, log };
}

describe('PR #51: vitest 2.1.9 -> 4.1.12 with vite 5.4.21 installed', () => {
  it('flags the vite co-upgrade on the vitest bump (vite is declared nowhere: Renovate cannot move it)', async () => {
    const { planned, log } = await plan('@vitest/mocker', '2.1.9', 'GHSA-qxg6-89mg-rqv8');
    expect(planned?.parent).toMatchObject({ name: 'vitest', currentVersion: '2.1.9', targetVersion: '4.1.12' });
    expect(planned?.coUpgrades).toEqual([
      {
        name: 'vite',
        currentVersion: '5.4.21',
        range: VITE_PEER,
        requiredBy: 'vitest@4.1.12',
        kind: 'peer',
        declaredIn: [],
        note: `needs co-upgrade of vite to ${VITE_PEER}: vitest@4.1.12 requires it as a peer and the installed vite@5.4.21 does not satisfy it (vite is not declared in the workspace, so the bump alone cannot move it)`,
      },
    ]);
    expect(log.lines.find((l) => l.msg === 'parent bump needs co-upgrades')?.fields).toMatchObject({ parent: 'vitest', parent_to: '4.1.12', co_upgrades: 'vite (not declared)' });
  });

  it('the 4.1.11 target (other mocker advisory) needs the same co-upgrade', async () => {
    const { planned } = await plan('@vitest/mocker', '2.1.9', 'GHSA-82fw-gwwq-j7x9');
    expect(planned?.parent?.targetVersion).toBe('4.1.11');
    expect(planned?.coUpgrades?.map((c) => [c.name, c.range, c.requiredBy])).toEqual([['vite', VITE_PEER, 'vitest@4.1.11']]);
  });

  it('vitest 4.0.0 (tinypool) lists vite as a plain dependency: pnpm installs a fresh copy, no co-upgrade', async () => {
    const { planned } = await plan('tinypool', '1.1.1', 'GHSA-85c8-ppgw-ccpr');
    expect(planned?.parent).toMatchObject({ name: 'vitest', targetVersion: '4.0.0' });
    expect(planned?.coUpgrades).toBeUndefined();
  });

  it('vite declared by the root importer: the plan includes vite >= 6 at its lowest release no advisory affects', async () => {
    const lock = lockDeclaringVite('.');
    // Precondition: vitest is still the only direct dependency pulling @vitest/mocker in.
    expect(parsePnpmLockGraph(lock).directs.filter((d) => d.name === 'vite').map((d) => [d.importer, d.version])).toEqual([['.', '5.4.21']]);
    const { planned } = await plan('@vitest/mocker', '2.1.9', 'GHSA-qxg6-89mg-rqv8', lock);
    const [co] = planned?.coUpgrades ?? [];
    expect(co).toMatchObject({ name: 'vite', currentVersion: '5.4.21', range: VITE_PEER, kind: 'peer', declaredIn: ['.'] });
    const target = co!.targetVersion!;
    expect(npmScheme.satisfies(target, VITE_PEER)).toBe(true);
    // Not affected by any recorded vite advisory, and the lowest such release in range.
    const viteRanges = osvAdvisories.flatMap((a: Advisory) => rangesFor(a, 'npm', 'vite'));
    const vulnerable = affectedBy(npmScheme, viteRanges);
    expect(vulnerable(target)).toBe(false);
    const lower = Object.keys(pr51Packuments.vite!.versions)
      .filter((v) => !v.includes('-') && npmScheme.satisfies(v, VITE_PEER) && npmScheme.compare(v, target) < 0);
    expect(lower.every((v) => vulnerable(v))).toBe(true);
    expect(target).toBe('6.4.4'); // 6.4.2 fixes one vite advisory; 6.4.4 is the first clear of every recorded one
    expect(co!.note).toBe(`co-upgrade vite 5.4.21 -> 6.4.4: vitest@4.1.12 requires vite@${VITE_PEER}`);
  });
});

describe('findCoUpgrades rules', () => {
  const metadata = (deps: Record<string, string>, peers: Record<string, string>, versions: Record<string, string[]>): ParentMetadata => ({
    dependencies: async () => ({ ...peers, ...deps }),
    requiredPeers: async () => peers,
    versions: async (n) => (versions[n] ?? []).map((version) => ({ version })),
  });
  const base = (m: ParentMetadata, installed: Record<string, string[]>, declared: Record<string, { importer: string; version: string }[]> = {}): CoUpgradeInput => ({
    scheme: npmScheme,
    metadata: m,
    parent: { name: 'p', targetVersion: '2.0.0' },
    parentImporters: ['.'],
    installed: (n) => installed[n] ?? [],
    declared: (n) => declared[n] ?? [],
  });

  it('a satisfied required peer, an uninstalled peer and an undeclared plain dependency are no conflict', async () => {
    const m = metadata({ lib: '^3.0.0' }, { ok: '^1.0.0', absent: '^9.0.0' }, { ok: ['1.0.0'], absent: ['9.0.0'], lib: ['3.0.0'] });
    expect(await findCoUpgrades(base(m, { ok: ['1.2.0'], lib: ['2.0.0'] }))).toEqual([]);
  });

  it('a plain dependency the parent importer declares itself, outside the range, is a co-upgrade', async () => {
    const m = metadata({ lib: '^3.0.0' }, {}, { lib: ['2.0.0', '3.0.0', '3.1.0'] });
    const out = await findCoUpgrades({ ...base(m, { lib: ['2.0.0'] }, { lib: [{ importer: '.', version: '2.0.0' }] }), isVulnerable: async (_n, v) => v === '3.0.0' });
    expect(out).toEqual([
      { name: 'lib', currentVersion: '2.0.0', range: '^3.0.0', requiredBy: 'p@2.0.0', kind: 'dependency', declaredIn: ['.'], targetVersion: '3.1.0', note: 'co-upgrade lib 2.0.0 -> 3.1.0: p@2.0.0 requires lib@^3.0.0' },
    ]);
    // Declared by another importer only: that importer's copy is not shared with the parent.
    expect(await findCoUpgrades(base(m, { lib: ['2.0.0'] }, { lib: [{ importer: 'apps/x', version: '2.0.0' }] }))).toEqual([]);
  });

  it('a peer the importer pins itself is judged by that version, and a range nothing satisfies is skipped', async () => {
    const m = metadata({}, { vite: '^6.0.0', ghost: '^99.0.0' }, { vite: ['5.4.21', '6.0.0'], ghost: ['1.0.0'] });
    const out = await findCoUpgrades(base(m, { vite: ['5.4.21', '6.0.0'], ghost: ['1.0.0'] }, { vite: [{ importer: '.', version: '5.4.21' }] }));
    expect(out.map((c) => [c.name, c.currentVersion, c.targetVersion])).toEqual([['vite', '5.4.21', '6.0.0']]);
  });
});
