/** A 'scan' check ends the scan in the tracker (stage done, package count); daily matches leave progress alone. */
import { describe, expect, it } from 'vitest';
import type { Sbom, TenantContext } from '@cvecatcher/contracts';
import { RecordingLogger, T, sampleAsset, tenantContext } from '@cvecatcher/contracts/fakes';
import { createCheckActivities, type ScanDoneSink } from '../src/activities/checks.js';
import { InMemoryCheckHistory } from './check-world.js';

function acts(sink: ScanDoneSink, ctx: TenantContext = tenantContext(T), history = true) {
  return createCheckActivities({
    contextFor: async () => ctx,
    ...(history ? { checkHistory: new InMemoryCheckHistory() } : {}),
    findings: { get: async () => null },
    sboms: { latest: async () => ({ sourceRevision: 'rev', components: [sampleAsset('a', '1.0.0'), sampleAsset('b', '2.0.0')] }) as unknown as Sbom },
    fullMatch: async () => [],
    scanProgress: sink,
  });
}
const input = (kind: 'scan' | 'daily-match') => ({ targetId: 'tgt-shop', checkId: 'c1', checkedAt: '2026-12-02T10:05:00.000Z', kind, scope: 'full' as const, matched: [] });

describe('recordCheck marks a scan done', () => {
  it('scan -> done with packages; daily-match -> nothing; also without check history', async () => {
    for (const history of [true, false]) {
      const puts: unknown[] = [];
      const a = acts({ put: async (_c, r) => { puts.push(r); } }, tenantContext(T), history);
      await a.recordCheck(T, input('scan'));
      await a.recordCheck(T, input('daily-match'));
      expect(puts).toEqual([{ targetId: 'tgt-shop', stage: 'done', packages: 2, updatedAt: '2026-12-02T10:05:00.000Z' }]);
    }
  });

  it('a failing progress store never fails the check', async () => {
    const logger = new RecordingLogger();
    const a = acts({ put: async () => { throw new Error('db down'); } }, { ...tenantContext(T), logger });
    await expect(a.recordCheck(T, input('scan'))).resolves.toMatchObject({ checkId: 'c1' });
    expect(logger.lines.some((l) => l.msg === 'scan progress not stored')).toBe(true);
  });
});
