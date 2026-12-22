import { describe, expect, it } from 'vitest';
import type { Finding, Suppression } from '@cvecatcher/contracts';
import { buildDigest, compareActions, DIGEST_MAX_ACTIONS, type DigestInput } from '../../src/email/index.js';
import { finding, PERIOD, sampleDigest } from './fixtures.js';

/** Small deterministic PRNG (mulberry32) so property runs are reproducible. */
function rng(seed: number) {
  return () => {
    seed |= 0; seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const STATES: Finding['state'][] = ['NEW', 'NOT_AFFECTED', 'AFFECTED', 'NEEDS_HUMAN', 'FIX_AVAILABLE', 'PR_OPEN', 'AWAITING_REVIEW', 'FIXED', 'AUTO_MERGED'];
const TIERS = ['critical', 'high', 'medium', 'low'] as const;
const fix = (v: string) => ({ currentVersion: '1', targetVersion: v, bump: 'patch' as const, fixedVersions: [v], remainingAdvisories: [], withinConstraint: true, foundAt: PERIOD.start });

function randomInput(seed: number): DigestInput {
  const r = rng(seed);
  const pick = <T>(xs: readonly T[]) => xs[Math.floor(r() * xs.length)]!;
  const n = Math.floor(r() * 40);
  const findings: Finding[] = [];
  const suppressions: Record<string, Suppression> = {};
  for (let i = 0; i < n; i++) {
    const id = `f-${seed}-${i}`;
    const state = pick(STATES);
    findings.push(finding(id, {
      advisoryId: `GHSA-${pick(['a', 'b', 'c', 'd'])}`, name: pick(['lodash', 'tar', 'qs', 'semver']), version: pick(['1.0.0', '2.0.0']),
      targetRef: pick(['acme/a', 'acme/b']), tier: pick(TIERS), score: Math.floor(r() * 100), kev: r() < 0.1, state,
      ...(r() < 0.5 ? { fix: fix(pick(['1.0.1', '2.0.1'])) } : {}),
      createdAt: r() < 0.5 ? '2026-11-24T00:00:00.000Z' : '2026-10-01T00:00:00.000Z',
      ...(state === 'FIXED' ? { fixedAt: r() < 0.5 ? '2026-11-25T00:00:00.000Z' : '2026-11-01T00:00:00.000Z' } : {}),
    }));
    if (r() < 0.15) suppressions[id] = { kind: 'snooze', reason: 'later', by: 'u', at: PERIOD.start };
  }
  const fixes = Array.from({ length: Math.floor(r() * 5) }, (_, i) => ({
    advisoryId: `GHSA-${i}`, packageName: pick(['lodash', 'tar']), fixedVersion: `9.${i}.0`, releasedAt: r() < 0.7 ? '2026-11-26T00:00:00.000Z' : '2026-11-01T00:00:00.000Z',
  }));
  return { period: PERIOD, findings, suppressions, fixes, coverage: { before: { targets: ['acme/a'] }, after: { targets: ['acme/a', 'acme/b'] } } };
}

function shuffle<T>(xs: readonly T[], seed: number): T[] {
  const r = rng(seed);
  const a = [...xs];
  for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1)); [a[i], a[j]] = [a[j]!, a[i]!]; }
  return a;
}

describe('buildDigest', () => {
  it('summarises the sample week', () => {
    const d = sampleDigest();
    expect(d.counts).toEqual({ open: 5, newThisWeek: 5, fixedThisWeek: 1, suppressed: 1, exploited: 1, byTier: { critical: 1, high: 1, medium: 2, low: 1 } });
    expect(d.topActions.map((a) => [a.kind, a.packageName, a.findingIds])).toEqual([
      ['review-pr', 'log4j-core', ['f-3']],
      ['upgrade', 'lodash', ['f-1', 'f-2']],
      ['mitigate', 'tar', ['f-5']],
      ['triage', 'minimist', ['f-4']],
    ]);
    expect(d.topActions[1]).toMatchObject({ advisoryIds: ['GHSA-aaaa-bbbb-cccc', 'GHSA-dddd-eeee-ffff'], tier: 'high', score: 82, fixVersion: '4.17.21' });
    expect(d.fixesReleased).toEqual([{ advisoryId: 'GHSA-jjjj-kkkk-llll', ecosystem: 'npm', packageName: 'tar', fixedVersion: '6.1.9', releasedAt: '2026-11-27T08:00:00.000Z', findings: 1 }]);
    expect(d.coverage).toEqual({ targetsNow: 2, targetsAdded: ['acme/billing'], targetsRemoved: [], ecosystemsAdded: ['maven'], ecosystemsRemoved: [] });
  });

  it('accepts suppressions as a Map or a record', () => {
    const input = randomInput(7);
    const asMap = new Map(Object.entries(input.suppressions as Record<string, Suppression>));
    expect(buildDigest({ ...input, suppressions: asMap })).toEqual(buildDigest(input));
  });

  for (let seed = 1; seed <= 200; seed++) {
    if (seed > 3 && seed % 20 !== 0) continue; // keep the run short: seeds 1-3 and every 20th
    it(`properties hold (seed ${seed})`, () => {
      const input = randomInput(seed);
      const d = buildDigest(input);
      // stable: input order and duplicates do not matter
      expect(buildDigest({ ...input, findings: shuffle(input.findings, seed + 1), fixes: shuffle(input.fixes, seed + 2) })).toEqual(d);
      expect(buildDigest({ ...input, findings: [...input.findings, ...input.findings.slice(0, 3)] })).toEqual(d);
      // capped
      expect(d.topActions.length).toBeLessThanOrEqual(DIGEST_MAX_ACTIONS);
      // sorted
      for (let i = 1; i < d.topActions.length; i++) expect(compareActions(d.topActions[i - 1]!, d.topActions[i]!)).toBeLessThan(0);
      // counts consistent
      const total = d.topActions.length + d.moreActions;
      expect(total).toBeLessThanOrEqual(d.counts.open);
      expect(Object.values(d.counts.byTier).reduce((a, b) => a + b, 0)).toBe(d.counts.open);
      expect(d.topActions.reduce((a, x) => a + x.findingIds.length, 0)).toBeLessThanOrEqual(d.counts.open);
      // suppressed findings never show up as actions
      const sup = new Set(Object.keys(input.suppressions));
      for (const a of d.topActions) for (const id of a.findingIds) expect(sup.has(id)).toBe(false);
      // fixes only from the period, newest first
      for (const f of d.fixesReleased) expect(f.releasedAt >= PERIOD.start && f.releasedAt < PERIOD.end).toBe(true);
      for (let i = 1; i < d.fixesReleased.length; i++) expect(d.fixesReleased[i - 1]!.releasedAt >= d.fixesReleased[i]!.releasedAt).toBe(true);
    });
  }

  it('caps at maxActions and reports the rest', () => {
    const findings = Array.from({ length: 25 }, (_, i) => finding(`f-${String(i).padStart(2, '0')}`, { name: `pkg-${i}`, score: i }));
    const d = buildDigest({ period: PERIOD, findings, suppressions: {}, fixes: [] });
    expect(d.topActions).toHaveLength(10);
    expect(d.moreActions).toBe(15);
    expect(d.topActions[0]!.packageName).toBe('pkg-24');
    expect(buildDigest({ period: PERIOD, findings, suppressions: {}, fixes: [], maxActions: 3 }).topActions.map((a) => a.score)).toEqual([24, 23, 22]);
  });

  it('puts exploited findings first even with a lower score', () => {
    const d = buildDigest({ period: PERIOD, findings: [finding('a', { name: 'x', score: 99, tier: 'critical' }), finding('b', { name: 'y', score: 10, tier: 'low', kev: true })], suppressions: {}, fixes: [] });
    expect(d.topActions.map((a) => a.packageName)).toEqual(['y', 'x']);
  });

  it('is empty and quiet for an empty week', () => {
    const d = buildDigest({ period: PERIOD, findings: [], suppressions: {}, fixes: [] });
    expect(d).toEqual({
      period: PERIOD, counts: { open: 0, newThisWeek: 0, fixedThisWeek: 0, suppressed: 0, exploited: 0, byTier: { critical: 0, high: 0, medium: 0, low: 0 } },
      topActions: [], moreActions: 0, cards: [], moreCards: 0, quietWeek: true, fixesReleased: [], coverage: { targetsNow: 0, targetsAdded: [], targetsRemoved: [], ecosystemsAdded: [], ecosystemsRemoved: [] },
    });
  });
});

describe('open count (integrator, Wave 19)', () => {
  it('counts NEW findings as open, like the web app and the API', async () => {
    const { buildDigest } = await import('../../src/email/index.js');
    const { finding, PERIOD } = await import('./fixtures.js');
    const d = buildDigest({ period: PERIOD, findings: [finding('n', { state: 'NEW' })], suppressions: {}, fixes: [] });
    expect(d.counts.open).toBe(1);
  });
});
