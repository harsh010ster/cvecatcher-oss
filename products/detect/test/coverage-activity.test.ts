import { describe, expect, it } from 'vitest';
import type { Sbom, TenantContext } from '@cvecatcher/contracts';
import { RecordingLogger } from '@cvecatcher/contracts/fakes';
import { buildFakeWorld, type FakeWorld } from '@cvecatcher/testkit';
import { InMemoryCoverageStatsStore, type CoverageScanStats, type CoverageStatsStore } from '../src/index.js';
import { detectActivitiesFor } from './helpers.js';

const T = 't-acme';

async function putNewer(world: FakeWorld, targetId: string, over: Partial<Sbom>): Promise<void> {
  const prev = (await world.inventory.sboms.latest(world.ctx, targetId))!;
  await world.inventory.sboms.put(world.ctx, { ...prev, ...over, generatedAt: new Date(Date.parse(prev.generatedAt) + 60_000).toISOString() });
}

describe('detect writes coverage stats in the coverage-gap activity', () => {
  it('records content-free stats for every full match, next to detect.coverage_gaps', async () => {
    const world = await buildFakeWorld({ repos: ['node-lodash'] });
    const sbom = (await world.inventory.sboms.latest(world.ctx, 'tgt-node-lodash'))!;
    const base = sbom.components[0]!;
    await putNewer(world, 'tgt-node-lodash', {
      id: `${sbom.id}-gaps`,
      gaps: [{ kind: 'unread-manifest', path: 'services/acme-billing/conanfile.txt', count: 1, detail: 'conanfile.txt in services/acme-billing was not read' }],
      components: [...sbom.components, { ...base, id: 'n1', purl: undefined, cpe: undefined, ecosystem: 'oci', name: 'acme-private-image' }] as never,
    });
    const coverageStats = new InMemoryCoverageStatsStore();
    const { activities } = detectActivitiesFor(world, { audit: world.platform.audit, coverageStats });

    await activities.matchTarget(T, 'tgt-node-lodash', ['GHSA-35jh-r3h4-6jhm']); // advisory-driven round: nothing recorded
    expect(await coverageStats.current(world.ctx)).toEqual([]);

    await activities.matchTarget(T, 'tgt-node-lodash', 'all');
    await activities.matchTarget(T, 'tgt-node-lodash', 'all'); // same SBOM again: same scan, not a new trend point
    const [cur] = await coverageStats.current(world.ctx);
    expect(cur).toEqual({
      targetId: 'tgt-node-lodash', scanId: `${sbom.id}-gaps`, recordedAt: world.clock.now().toISOString(),
      total: sbom.components.length + 1, checked: sbom.components.length,
      byEcosystem: [{ key: 'npm', total: 2, checked: 2 }, { key: 'oci', total: 1, checked: 0 }],
      gaps: [
        { kind: 'unread-manifest', ecosystem: null, basename: 'conanfile.txt', entries: 1, components: 1 },
        { kind: 'unsupported-ecosystem', ecosystem: 'oci', basename: null, entries: 1, components: 1 },
      ],
    });
    expect(JSON.stringify(cur)).not.toMatch(/acme|services/);
    expect(await coverageStats.trend(world.ctx)).toHaveLength(1);
    // The audit event is still written, from the same typed gaps.
    const [ev] = (await world.platform.audit.list(T)).filter((e) => e.action === 'detect.coverage_gaps');
    expect((ev!.data['typedGaps'] as unknown[]).length).toBe(2);
  });

  it('records scans without gaps too (100% coverage is a trend point)', async () => {
    const world = await buildFakeWorld({ repos: ['node-lodash'] });
    const coverageStats = new InMemoryCoverageStatsStore();
    const { activities } = detectActivitiesFor(world, { audit: world.platform.audit, coverageStats });
    await activities.matchTargetPage(T, 'tgt-node-lodash', 'all', { after: null, size: 1 });
    expect((await world.platform.audit.list(T)).filter((e) => e.action === 'detect.coverage_gaps')).toEqual([]);
    const [cur] = await coverageStats.current(world.ctx);
    expect(cur).toMatchObject({ targetId: 'tgt-node-lodash', total: 2, checked: 2, gaps: [] });
  });

  it('a failing stats store never fails the detect round', async () => {
    const world = await buildFakeWorld({ repos: ['node-lodash'] });
    const logger = new RecordingLogger();
    const broken: CoverageStatsStore = {
      record: async (_ctx: TenantContext, _s: CoverageScanStats) => { throw new TypeError('connection reset with secret token'); },
      current: async () => [], trend: async () => [], platformGaps: async () => [],
    };
    const { activities } = detectActivitiesFor(world, { coverageStats: broken, contextFor: async (t) => ({ ...world.ctxFor(t), logger }) });
    const got = await activities.matchTarget(T, 'tgt-node-lodash', 'all');
    expect(got.length).toBeGreaterThan(0);
    const warn = logger.lines.find((e) => e.msg === 'coverage stats not recorded');
    expect(warn?.fields).toMatchObject({ error: 'TypeError' });
    expect(JSON.stringify(logger.lines)).not.toContain('secret token');
  });
});
