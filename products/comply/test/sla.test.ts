import { describe, expect, it } from 'vitest';
import { sampleAsset, sampleFinding } from '@cvecatcher/contracts/fakes';
import type { Finding, PriorityTier } from '@cvecatcher/contracts';
import { canonicalJson } from '@cvecatcher/contracts';
import { computeSlaMetrics } from '../src/index.js';

let n = 0;
function f(tier: PriorityTier, team: string, state: Finding['state'], createdAt: string, updatedAt = createdAt): Finding {
  n++;
  const base = sampleFinding(sampleAsset(`pkg${n}`, '1.0.0'));
  return {
    ...base, id: `finding:${n}`, state, createdAt, updatedAt,
    owner: { ...base.owner, teamId: team },
    priority: { ...base.priority, tier },
  };
}

const D = (day: number) => `2026-01-${String(day).padStart(2, '0')}T00:00:00.000Z`;
const findings: Finding[] = [
  f('critical', 'payments', 'FIXED', D(1), D(3)), // 48h
  f('critical', 'payments', 'FIXED', D(1), D(11)), // 240h (over 7d SLA)
  f('critical', 'platform', 'AFFECTED', D(1)), // open, age 30d at asOf -> overdue
  f('high', 'platform', 'PR_OPEN', D(25)), // open, 6d -> not overdue
  f('high', 'platform', 'NOT_AFFECTED', D(2), D(3)),
  f('low', 'payments', 'FIXED', D(1), D(2)), // 24h
];
const asOf = '2026-01-31T00:00:00.000Z';

describe('SLA metrics', () => {
  it('computes MTTR, open and overdue counts per tier', () => {
    const r = computeSlaMetrics(findings, { asOf });
    const crit = r.byTier.find((t) => t.tier === 'critical')!;
    expect(crit).toEqual({ tier: 'critical', open: 1, openOverdue: 1, oldestOpenAgeHours: 720, fixed: 2, notAffected: 0, mttrHours: 144, medianTtrHours: 144, fixedWithinSlaRatio: 0.5 });
    const high = r.byTier.find((t) => t.tier === 'high')!;
    expect(high).toMatchObject({ open: 1, openOverdue: 0, fixed: 0, notAffected: 1, mttrHours: null });
    expect(r.byTier.find((t) => t.tier === 'medium')).toMatchObject({ open: 0, fixed: 0, mttrHours: null, oldestOpenAgeHours: null });
    expect(r.total).toMatchObject({ open: 2, fixed: 3, notAffected: 1, mttrHours: 104, medianTtrHours: 48 });
  });

  it('breaks down by team (sorted) and tier', () => {
    const r = computeSlaMetrics(findings, { asOf });
    expect(r.byTeam.map((t) => t.teamId)).toEqual(['payments', 'platform']);
    expect(r.byTeam[0]!.total).toMatchObject({ open: 0, fixed: 3 });
    expect(r.byTeam[1]!.byTier.find((t) => t.tier === 'critical')).toMatchObject({ open: 1, openOverdue: 1 });
  });

  it('honours custom SLAs and is order independent', () => {
    const a = computeSlaMetrics(findings, { asOf, slaDays: { critical: 60 } });
    expect(a.byTier[0]).toMatchObject({ openOverdue: 0, fixedWithinSlaRatio: 1 });
    expect(canonicalJson(computeSlaMetrics([...findings].reverse(), { asOf }))).toBe(canonicalJson(computeSlaMetrics(findings, { asOf })));
  });

  it('handles empty input and rejects bad asOf', () => {
    expect(computeSlaMetrics([], { asOf }).total).toMatchObject({ open: 0, mttrHours: null });
    expect(() => computeSlaMetrics([], { asOf: 'now' })).toThrow(RangeError);
  });
});
