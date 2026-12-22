/**
 * Every completed scan saves a report. recordCheck hands the scan's matched findings (as stored then)
 * to the scan report sink after a 'scan' check; daily re-matches save none, and a failing sink never fails the check.
 */
import { describe, expect, it } from 'vitest';
import { findingId, type Finding, type Sbom } from '@cvecatcher/contracts';
import { ADV_LODASH, sampleAsset, sampleFinding, T, tenantContext } from '@cvecatcher/contracts/fakes';
import { createCheckActivities, type ScanSnapshotInput } from '../src/activities/checks.js';
import { InMemoryCheckHistory } from './check-world.js';

const ctx = tenantContext(T);
const TARGET = 'tgt-shop';

function make(key: string): Finding {
  const asset = sampleAsset(`pkg-${key}`, '1.0.0', 'npm', { location: { targetId: TARGET, manifestPath: 'package-lock.json', direct: true } });
  const adv = { ...ADV_LODASH, id: `CVE-2026-${key}` };
  return { ...sampleFinding(asset, adv), id: findingId(T, adv.id, asset.id, 'payments'), state: 'AFFECTED' };
}

function world(sink: (input: ScanSnapshotInput) => Promise<void>, stored: Finding[]) {
  const findings = new Map(stored.map((f) => [f.id, f]));
  return createCheckActivities({
    contextFor: async () => ctx,
    checkHistory: new InMemoryCheckHistory(),
    checkEmail: { decide: () => ({ send: 'none' }), alert: async () => undefined, findingWait: { tries: 1, delayMs: 0 } },
    findings: { get: async (_c, id) => findings.get(id) ?? null },
    sboms: { latest: async () => ({ sourceRevision: 'rev-abc' }) as Sbom },
    fullMatch: async () => [],
    scanReports: { snapshot: async (_c, input) => sink(input) },
  });
}

describe('recordCheck: scan reports', () => {
  const a = make('0001');
  const b = make('0002');
  const notYet = make('0003');

  it('a scan saves one report with the matched findings, the revision, and how many were not written yet', async () => {
    const saved: ScanSnapshotInput[] = [];
    const acts = world(async (i) => { saved.push(i); }, [a, b]);
    await acts.recordCheck(T, { targetId: TARGET, checkId: 'c1', checkedAt: '2026-12-01T06:00:00.000Z', kind: 'scan', scope: 'full', matched: [a, b, notYet].map((f) => ({ findingId: f.id, exploited: false })) });
    expect(saved).toHaveLength(1);
    expect(saved[0]).toMatchObject({ targetId: TARGET, checkId: 'c1', checkedAt: '2026-12-01T06:00:00.000Z', revision: 'rev-abc', missing: 1 });
    expect(saved[0]!.findings.map((f) => f.id).sort()).toEqual([a.id, b.id].sort());
  });

  it('a daily re-match saves no report', async () => {
    const saved: ScanSnapshotInput[] = [];
    const acts = world(async (i) => { saved.push(i); }, [a]);
    await acts.recordCheck(T, { targetId: TARGET, checkId: 'd1', checkedAt: '2026-12-02T06:00:00.000Z', kind: 'daily-match', scope: 'full', matched: [{ findingId: a.id, exploited: false }] });
    expect(saved).toEqual([]);
  });

  it('a failing report store never fails the check', async () => {
    const acts = world(async () => { throw new Error('db down'); }, [a]);
    const r = await acts.recordCheck(T, { targetId: TARGET, checkId: 'c1', checkedAt: '2026-12-01T06:00:00.000Z', kind: 'scan', scope: 'full', matched: [{ findingId: a.id, exploited: false }] });
    expect(r.checkId).toBe('c1');
  });
});
