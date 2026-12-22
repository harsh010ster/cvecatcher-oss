/**
 * WP-40 acceptance (dogfood D4): on cvecatcher's own pnpm-lock.yaml, the transitive vite / tinypool / @vitest/mocker
 * findings get a parent bump of vitest, computed from recorded registry data and OSV records. Hermetic.
 */
import { describe, expect, it } from 'vitest';
import type { Finding } from '@cvecatcher/contracts';
import { sampleAsset, sampleFinding } from '@cvecatcher/contracts/fakes';
import { createNpmParentMetadata, parsePnpmLockGraph, parentChains, planRemediation, type WatchRemediationDeps } from '../../src/index.js';
import { advisory, cvecatcherLock, memoryLogger, npmAdapter, npmScheme, PackumentHttp } from './helpers.js';

const NOW = '2026-11-28T00:00:00.000Z';

function transitive(name: string, version: string, advisoryId: string): Finding {
  const asset = sampleAsset(name, version, 'npm', { location: { targetId: 'tgt-self', manifestPath: 'pnpm-lock.yaml', direct: false, scope: 'development' } });
  return { ...sampleFinding(asset), advisoryId };
}

async function plan(name: string, version: string, advisoryId: string) {
  const finding = transitive(name, version, advisoryId);
  const adapter = npmAdapter();
  const adv = advisory(advisoryId);
  const fix = await adapter.minimalSafeUpgrade({ packageName: name, currentVersion: version, advisory: adv, otherAdvisories: [], now: NOW });
  const http = new PackumentHttp();
  const deps: WatchRemediationDeps = { schemes: [npmScheme], metadata: () => createNpmParentMetadata(http) };
  const log = memoryLogger();
  const planned = await planRemediation(
    { finding, advisory: adv, adapter, advisories: { query: async () => [] }, fix, now: NOW, log, readFile: async (p) => (p === 'pnpm-lock.yaml' ? cvecatcherLock : null) },
    deps,
  );
  return { fix, planned, http, log };
}

describe('dogfood D4: transitive findings on this repo', () => {
  it('finds vitest as the only direct dependency pulling vite / tinypool / @vitest/mocker in', () => {
    const g = parsePnpmLockGraph(cvecatcherLock);
    for (const [name, version] of [['vite', '5.4.21'], ['tinypool', '1.1.1'], ['@vitest/mocker', '2.1.9']] as const) {
      const chains = parentChains(g, name, version);
      expect(chains.length).toBeGreaterThan(0);
      expect([...new Set(chains.map((c) => c.direct.name))]).toEqual(['vitest']);
      expect([...new Set(chains.map((c) => c.direct.version))]).toEqual(['2.1.9']);
    }
    // vite is reached directly, through vite-node and through @vitest/mocker (peer).
    const vitePaths = [...new Set(parentChains(g, 'vite', '5.4.21').map((c) => c.path.join('>')))].sort();
    expect(vitePaths).toEqual(['@vitest/mocker>vite', 'vite', 'vite-node>vite']);
  });

  it('vite: NO vitest version fixes it (real PR #34: vitest 4.1.x requires vite as a peer, pnpm keeps vite 5.4.21)', async () => {
    const { fix, planned, log } = await plan('vite', '5.4.21', 'GHSA-4w7w-66w2-5vf9');
    expect(fix?.targetVersion).toBe('6.4.2');
    // vitest 4.0.x would re-resolve vite (plain dependency), but every 4.1.x keeps the installed copy, and a range on
    // 4.x resolves the newest 4.1.x. The finding keeps its plain fix: the importer must declare vite itself.
    expect(planned?.parent).toBeUndefined();
    expect(planned?.targetVersion).toBe('6.4.2');
    expect(log.lines.some((l) => l.msg === 'parent bump: no parent version removes the vulnerable package yet')).toBe(true);
  });

  it('tinypool: vitest 4 no longer depends on tinypool at all', async () => {
    const { planned } = await plan('tinypool', '1.1.1', 'GHSA-85c8-ppgw-ccpr');
    expect(planned?.parent).toMatchObject({ name: 'vitest', targetVersion: '4.0.0' });
  });

  it('@vitest/mocker is pinned exactly by vitest: the parent target follows the mocker fix', async () => {
    expect((await plan('@vitest/mocker', '2.1.9', 'GHSA-82fw-gwwq-j7x9')).planned?.parent).toMatchObject({ name: 'vitest', targetVersion: '4.1.11' });
    expect((await plan('@vitest/mocker', '2.1.9', 'GHSA-qxg6-89mg-rqv8')).planned?.parent).toMatchObject({ name: 'vitest', targetVersion: '4.1.12' });
  });

  it('fetches each packument once per plan', async () => {
    const { http } = await plan('vite', '5.4.21', 'GHSA-587h-7wmj-h5pm');
    expect(new Set(http.urls).size).toBe(http.urls.length);
  });
});
