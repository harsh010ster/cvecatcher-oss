/**
 * WP-124 recordCheck: one CheckRecord per check, diffed against the previous check of the same target (scan, quiet
 * daily match, new, fixed, back again, escalation, delta carry-over), and the daily-check e-mail decision table
 * (notify's checkEmail, WP-123: the real rule, imported from its source).
 */
import { describe, expect, it } from 'vitest';
import { findingId, type Finding, type InventoryDelta, type Sbom } from '@cvecatcher/contracts';
import { ADV_LODASH, InMemoryInventoryDeltaRepository, sampleAsset, sampleFinding, T, tenantContext } from '@cvecatcher/contracts/fakes';
// The design's rule itself (packages/notify, WP-123); detect does not depend on notify, apps/worker wires it.
import { checkEmail } from '../../../packages/notify/src/email/digest.js';
import { assetIdOfFinding, carryOver, createCheckActivities, diffStates, stateOf, type DailyCheckEmail } from '../src/activities/checks.js';
import type { CheckedFinding, RecordCheckInput } from '../src/workflows/checks.js';
import { InMemoryCheckHistory } from './check-world.js';

const ctx = tenantContext(T);
const TARGET = 'tgt-shop';

function make(key: string, over: { tier?: Finding['priority']['tier']; kev?: boolean; fix?: boolean; assetName?: string } = {}): Finding {
  const asset = sampleAsset(over.assetName ?? `pkg-${key}`, '1.0.0', 'npm', { location: { targetId: TARGET, manifestPath: 'package-lock.json', direct: true } });
  const adv = { ...ADV_LODASH, id: `CVE-2026-${key}` };
  const base = sampleFinding(asset, adv);
  return {
    ...base,
    id: findingId(T, adv.id, asset.id, 'payments'),
    state: 'AFFECTED',
    priority: { ...base.priority, tier: over.tier ?? 'medium', factors: { ...base.priority.factors, kev: over.kev ?? false } },
    ...(over.fix ? { fix: { currentVersion: '1.0.0', targetVersion: '1.0.1', bump: 'patch' as const, fixedVersions: ['1.0.1'], remainingAdvisories: [], withinConstraint: true, foundAt: '2026-11-30T00:00:00.000Z' } } : {}),
  };
}

const F = {
  a: make('0001'),
  b: make('0002'),
  c: make('0003'),
  critFix: make('0004', { tier: 'critical', fix: true }),
  kev: make('0005', { kev: true }),
};
const m = (f: Finding, over: Partial<CheckedFinding> = {}): CheckedFinding => ({ findingId: f.id, exploited: f.priority.factors.kev, ...over });

function world(opts: { email?: boolean; deltas?: InventoryDelta[]; full?: CheckedFinding[] } = {}) {
  const history = new InMemoryCheckHistory();
  const findings = new Map(Object.values(F).map((f) => [f.id, f]));
  const alerts: string[][] = [];
  const deltas = new InMemoryInventoryDeltaRepository();
  const fullCalls: string[] = [];
  const email: DailyCheckEmail = {
    decide: checkEmail,
    alert: async (_c, fs) => { alerts.push(fs.map((f) => f.id)); },
    findingWait: { tries: 2, delayMs: 0 },
  };
  const acts = createCheckActivities({
    contextFor: async () => ctx,
    checkHistory: history,
    ...(opts.email === false ? {} : { checkEmail: email }),
    findings: { get: async (_c, id) => findings.get(id) ?? null },
    sboms: { latest: async () => ({ sourceRevision: 'rev-abc' }) as Sbom },
    inventoryDeltas: deltas,
    fullMatch: async (_c, _t, targetId) => { fullCalls.push(targetId); return opts.full ?? []; },
  });
  let n = 0;
  const run = async (kind: RecordCheckInput['kind'], matched: CheckedFinding[], over: Partial<RecordCheckInput> = {}) => {
    n++;
    const checkedAt = new Date(Date.UTC(2026, 10, n, 6, 10)).toISOString();
    return acts.recordCheck(T, { targetId: TARGET, checkId: `c${n}`, checkedAt, kind, scope: 'full', matched, ...over });
  };
  return { history, findings, alerts, deltas, fullCalls, acts, run, last: () => history.all().at(-1)! };
}

describe('recordCheck: check records', () => {
  it('a scan records revision, counts and state; the first check has nothing to compare with', async () => {
    const w = world();
    const r = await w.run('scan', [m(F.a), m(F.b), m(F.kev)]);
    expect(r).toEqual({ checkId: 'c1', newCount: 0, fixedCount: 0, escalatedCount: 0, email: 'none' });
    expect(w.last()).toMatchObject({
      tenantId: T, targetId: TARGET, kind: 'scan', revision: 'rev-abc', counts: { open: 3, exploited: 1 },
      newFindingIds: [], fixedFindingIds: [], escalatedFindingIds: [],
      state: { open: [F.a.id, F.b.id, F.kev.id].sort(), exploited: [F.kev.id] },
    });
  });

  it('a quiet daily match is recorded too, with no e-mail', async () => {
    const w = world();
    await w.run('scan', [m(F.a), m(F.b)]);
    const r = await w.run('daily-match', [m(F.b), m(F.a)]);
    expect(r).toMatchObject({ newCount: 0, fixedCount: 0, escalatedCount: 0, email: 'none' });
    expect(w.history.all()).toHaveLength(2);
    expect(w.last()).toMatchObject({ kind: 'daily-match', counts: { open: 2, exploited: 0 }, newFindingIds: [], fixedFindingIds: [] });
    expect(w.alerts).toEqual([]);
  });

  it('new and fixed against the previous check of the same target', async () => {
    const w = world();
    await w.run('scan', [m(F.a), m(F.b)]);
    await w.run('scan', [m(F.a), m(F.c)]);
    expect(w.last()).toMatchObject({ newFindingIds: [F.c.id], fixedFindingIds: [F.b.id], counts: { open: 2, exploited: 0 } });
  });

  it('fixed, then back again: new again in the check that matches it', async () => {
    const w = world();
    await w.run('scan', [m(F.a), m(F.b)]);
    await w.run('daily-match', [m(F.a)]);
    expect(w.last().fixedFindingIds).toEqual([F.b.id]);
    await w.run('scan', [m(F.a), m(F.b)]);
    expect(w.last().newFindingIds).toEqual([F.b.id]);
  });

  it('escalation: became exploited, or EPSS rose by more than 0.1 (not by less, not for a new finding)', async () => {
    const w = world({ email: false });
    await w.run('scan', [m(F.a, { epss: 0.1 }), m(F.b, { epss: 0.1 }), m(F.c, { epss: 0.1 })]);
    await w.run('daily-match', [m(F.a, { exploited: true, epss: 0.1 }), m(F.b, { epss: 0.25 }), m(F.c, { epss: 0.15 }), m(F.kev)]);
    expect(w.last()).toMatchObject({ escalatedFindingIds: [F.a.id, F.b.id].sort(), newFindingIds: [F.kev.id], counts: { exploited: 2 } });
  });

  it('a retried activity (same check id) compares with the check before it and rewrites the same row', async () => {
    const w = world({ email: false });
    await w.run('scan', [m(F.a)]);
    const input: RecordCheckInput = { targetId: TARGET, checkId: 'retry', checkedAt: '2026-11-20T06:10:00.000Z', kind: 'daily-match', scope: 'full', matched: [m(F.a), m(F.b)] };
    const first = await w.acts.recordCheck(T, input);
    const again = await w.acts.recordCheck(T, input);
    expect(again).toEqual(first);
    expect(first.newCount).toBe(1);
    expect(w.history.all()).toHaveLength(2);
  });

  it('a delta scan carries untouched findings over and replaces the touched assets', async () => {
    const w = world({ email: false });
    await w.run('scan', [m(F.a), m(F.b, { epss: 0.3 }), m(F.kev)]);
    const bAsset = assetIdOfFinding(F.b.id)!;
    const cAsset = assetIdOfFinding(F.c.id)!;
    const delta: InventoryDelta = {
      id: 'd1', tenantId: T, targetId: TARGET, fromSbomId: 's1', toSbomId: 's2', fromRevision: 'r1', toRevision: 'r2', createdAt: '2026-11-02T00:00:00.000Z',
      added: [], removed: [], changed: [{ before: { ...F.b.asset, id: bAsset }, after: { ...F.c.asset, id: cAsset } }],
    };
    await w.deltas.put(ctx, delta);
    await w.run('scan', [m(F.c)], { scope: 'delta', deltaIds: ['d1'] });
    expect(w.last()).toMatchObject({ newFindingIds: [F.c.id], fixedFindingIds: [F.b.id], counts: { open: 3, exploited: 1 } });
    expect(w.last().state!.open).toEqual([F.a.id, F.c.id, F.kev.id].sort());
    expect(w.fullCalls).toEqual([]);
  });

  it('a delta that cannot be read falls back to a full match of the target', async () => {
    const w = world({ email: false, full: [m(F.a)] });
    await w.run('scan', [m(F.a), m(F.b)]);
    await w.run('scan', [], { scope: 'delta', deltaIds: ['missing'] });
    expect(w.fullCalls).toEqual([TARGET]);
    expect(w.last()).toMatchObject({ fixedFindingIds: [F.b.id], counts: { open: 1 } });
  });

  it('without a store nothing is recorded', async () => {
    const acts = createCheckActivities({
      contextFor: async () => ctx, findings: { get: async () => null }, sboms: { latest: async () => null }, fullMatch: async () => [],
    });
    expect(await acts.recordCheck(T, { targetId: TARGET, checkId: 'x', checkedAt: '2026-11-01T00:00:00.000Z', kind: 'scan', scope: 'full', matched: [] }))
      .toEqual({ checkId: 'x', newCount: 0, fixedCount: 0, escalatedCount: 0, email: 'none' });
  });
});

describe('daily-check e-mail decision table (design section 2)', () => {
  const cases: { name: string; before: CheckedFinding[]; after: CheckedFinding[]; email: 'none' | 'alert' | 'digest'; alerted: string[] }[] = [
    { name: 'quiet: nothing', before: [m(F.a)], after: [m(F.a)], email: 'none', alerted: [] },
    { name: 'only fixed: nothing now (weekly summary counts it)', before: [m(F.a), m(F.b)], after: [m(F.a)], email: 'none', alerted: [] },
    { name: 'new, medium: weekly summary', before: [m(F.a)], after: [m(F.a), m(F.b)], email: 'digest', alerted: [] },
    { name: 'new, critical with a fix: alert', before: [m(F.a)], after: [m(F.a), m(F.critFix)], email: 'alert', alerted: [F.critFix.id] },
    { name: 'new, exploited: alert', before: [m(F.a)], after: [m(F.a), m(F.kev)], email: 'alert', alerted: [F.kev.id] },
    { name: 'now exploited (escalated): alert', before: [m(F.a), m(F.b)], after: [m(F.a), m(F.b, { exploited: true })], email: 'alert', alerted: [F.b.id] },
    { name: 'EPSS jump only: nothing now', before: [m(F.a, { epss: 0.1 })], after: [m(F.a, { epss: 0.5 })], email: 'none', alerted: [] },
  ];
  for (const c of cases) {
    it(c.name, async () => {
      const w = world();
      // the "now exploited" case: the stored finding is exploited by now
      if (c.name.startsWith('now exploited')) w.findings.set(F.b.id, { ...F.b, priority: { ...F.b.priority, factors: { ...F.b.priority.factors, kev: true } } });
      await w.run('daily-match', c.before);
      const r = await w.run('daily-match', c.after);
      expect(r.email).toBe(c.email);
      expect(w.alerts).toEqual(c.alerted.length ? [c.alerted] : []);
    });
  }

  it('a scan never sends the daily-check e-mail (its findings follow their own lifecycle)', async () => {
    const w = world();
    await w.run('scan', [m(F.a)]);
    expect((await w.run('scan', [m(F.a), m(F.kev)])).email).toBe('none');
    expect(w.alerts).toEqual([]);
  });

  it('a new finding not written yet is waited for, then left to its lifecycle', async () => {
    const w = world();
    await w.run('daily-match', [m(F.a)]);
    w.findings.delete(F.kev.id);
    const r = await w.run('daily-match', [m(F.a), m(F.kev)]);
    expect(r.email).toBe('none');
    expect(w.alerts).toEqual([]);
  });
});

describe('pure helpers', () => {
  it('stateOf merges duplicates (exploited if either, the higher EPSS) and sorts', () => {
    expect(stateOf([m(F.b, { epss: 0.1 }), m(F.a), m(F.b, { exploited: true, epss: 0.4 })])).toEqual({ open: [F.a.id, F.b.id].sort(), exploited: [F.b.id], epss: { [F.b.id]: 0.4 } });
  });
  it('diffStates: the first check has no diff', () => {
    expect(diffStates(null, stateOf([m(F.a)]))).toEqual({ newIds: [], fixedIds: [], escalatedIds: [] });
  });
  it('assetIdOfFinding reads the asset id from a finding id, null for other shapes', () => {
    expect(assetIdOfFinding(findingId(T, 'CVE-1', 'asset-1', 'team'))).toBe('asset-1');
    expect(assetIdOfFinding('something-else')).toBeNull();
  });
  it('carryOver keeps findings with an unreadable id (never drops what it cannot place)', () => {
    const prev = { open: ['odd-id'], exploited: [], epss: {} };
    expect(carryOver(prev, new Set(['x']), []).open).toEqual(['odd-id']);
  });
});
