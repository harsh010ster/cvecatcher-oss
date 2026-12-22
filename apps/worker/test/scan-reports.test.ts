/** The worker's scan report writer adds the repository, triage decisions and coverage, then stores. */
import { describe, expect, it } from 'vitest';
import type { Suppression } from '@cvecatcher/contracts';
import { InMemoryTargetRepository, sampleFinding, sampleTarget, T, tenantContext } from '@cvecatcher/contracts/fakes';
import type { ScanReport } from '@cvecatcher/platform-core';
import { scanReportWriter } from '../src/scan-reports.js';

describe('scanReportWriter', () => {
  it('saves the repository name, each finding status at the scan time, the coverage line and grouped gaps', async () => {
    const ctx = tenantContext(T);
    const targets = new InMemoryTargetRepository();
    await targets.upsert(ctx, sampleTarget());
    const f = { ...sampleFinding(undefined, undefined, { state: 'AFFECTED' }) };
    const snooze: Suppression = { kind: 'snooze', until: '2027-01-01T00:00:00.000Z', reason: 'r', by: 'u', at: '2026-11-01T00:00:00.000Z' };
    const saved: ScanReport[] = [];
    const writer = scanReportWriter({
      reports: { record: async (_c, r) => { saved.push(r); } },
      targets,
      triage: { suppressions: async (_c, ids) => new Map(ids.map((id) => [id, snooze])) },
      coverage: { current: async () => [{ targetId: 'tgt-payments', scanId: 's', recordedAt: '2026-12-01T06:00:00.000Z', total: 10, checked: 8, byEcosystem: [], gaps: [{ kind: 'unsupported-ecosystem', ecosystem: 'nuget', basename: 'a.csproj', entries: 1, components: 2 }] }] },
    });
    await writer.snapshot(ctx, { targetId: 'tgt-payments', checkId: 'c1', checkedAt: '2026-12-01T06:10:00.000Z', revision: 'abc', findings: [f], missing: 0 });
    expect(saved).toHaveLength(1);
    const r = saved[0]!;
    expect(r).toMatchObject({ targetRef: 'acme/payments', revision: 'abc', coverage: { checked: 8, total: 10 }, counts: { found: 1, open: 0, snoozed: 1, notChecked: 2 } });
    expect(r.findings[0]).toMatchObject({ advisoryId: f.advisoryId, packageName: f.asset.name, status: 'snoozed' });
    expect(r.gaps).toEqual([{ kind: 'unsupported-ecosystem', entries: 1, components: 2, files: ['a.csproj'], ecosystems: ['nuget'] }]);
  });
});
