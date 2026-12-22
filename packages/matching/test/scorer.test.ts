import { describe, expect, it } from 'vitest';
import type { Environment, PriorityFactors, PriorityTier } from '@cvecatcher/contracts';
import { ADV_LODASH, ADV_LOG4J, sampleAsset, sampleTarget } from '@cvecatcher/contracts/fakes';
import { DefaultScorer, priorityFactors, tierFor } from '../src/index.js';

const scorer = new DefaultScorer();
const base: PriorityFactors = { kev: false, internetFacing: false, environment: 'dev', direct: true, malicious: false };
const TIER_RANK: Record<PriorityTier, number> = { low: 0, medium: 1, high: 2, critical: 3 };

describe('DefaultScorer: table', () => {
  const cases: [string, Partial<PriorityFactors>, number, PriorityTier][] = [
    ['all minimal', { cvss: 0, epss: 0, direct: false }, 0, 'low'],
    ['unknown cvss defaults to 5', {}, 30, 'low'],
    ['cvss 10 alone', { cvss: 10 }, 55, 'medium'],
    ['lodash in prod, internet-facing', { cvss: 7.2, internetFacing: true, environment: 'prod' }, 56, 'medium'],
    ['high cvss + exposure', { cvss: 9.8, epss: 0.5, internetFacing: true, environment: 'prod' }, 79, 'high'],
    ['critical', { cvss: 9.8, epss: 0.9, internetFacing: true, environment: 'prod' }, 87, 'critical'],
    ['KEV floor lifts a low score to high', { cvss: 2, kev: true, direct: false }, 60, 'high'],
    ['KEV adds on top of the floor', { cvss: 9, kev: true, internetFacing: true, environment: 'prod' }, 85, 'critical'],
    ['Log4Shell', { cvss: 10, epss: 0.97, kev: true, internetFacing: true, environment: 'prod' }, 100, 'critical'],
    ['malicious is always critical', { cvss: 0, malicious: true, direct: false }, 80, 'critical'],
    ['staging', { cvss: 5, environment: 'staging' }, 33, 'low'],
    ['clamps out-of-range inputs', { cvss: 42, epss: 7 }, 75, 'high'],
    ['negative inputs clamp to 0', { cvss: -3, epss: -1, direct: false }, 0, 'low'],
    ['NaN cvss is treated as unknown', { cvss: Number.NaN }, 30, 'low'],
  ];
  it.each(cases)('%s', (_n, f, score, tier) => {
    const p = scorer.score({ ...base, ...f });
    expect([p.score, p.tier]).toEqual([score, tier]);
    expect(p.factors).toEqual({ ...base, ...f });
  });

  it('tier thresholds', () => {
    expect([0, 34, 35, 59, 60, 79, 80, 100].map(tierFor)).toEqual(['low', 'low', 'medium', 'medium', 'high', 'high', 'critical', 'critical']);
  });

  it('is deterministic and does not mutate its input', () => {
    const f: PriorityFactors = { ...base, cvss: 7.3, epss: 0.12345 };
    const snapshot = JSON.stringify(f);
    expect(scorer.score(f)).toEqual(scorer.score({ ...f }));
    expect(JSON.stringify(f)).toBe(snapshot);
  });
});

describe('DefaultScorer: properties', () => {
  // deterministic exhaustive-ish grid instead of random sampling
  const cvssValues = [undefined, 0, 0.1, 1, 3.9, 4, 5, 6.9, 7, 7.2, 8.8, 9, 9.8, 10];
  const epssValues = [undefined, 0, 0.0001, 0.01, 0.1, 0.33333, 0.5, 0.97, 1];
  const envs: Environment[] = ['dev', 'staging', 'prod'];
  const bools = [false, true];
  const grid: PriorityFactors[] = [];
  for (const cvss of cvssValues) for (const epss of epssValues) for (const environment of envs)
    for (const kev of bools) for (const internetFacing of bools) for (const direct of bools) for (const malicious of bools) {
      const f: PriorityFactors = { kev, internetFacing, environment, direct, malicious };
      if (cvss !== undefined) f.cvss = cvss;
      if (epss !== undefined) f.epss = epss;
      grid.push(f);
    }

  function expectNotLower(lo: PriorityFactors, hi: PriorityFactors) {
    const a = scorer.score(lo), b = scorer.score(hi);
    if (!(b.score >= a.score && TIER_RANK[b.tier] >= TIER_RANK[a.tier])) {
      throw new Error(`monotonicity violated: ${JSON.stringify(lo)} -> ${a.score}/${a.tier} vs ${JSON.stringify(hi)} -> ${b.score}/${b.tier}`);
    }
  }

  it(`scores stay within 0..100 and tiers match thresholds (${grid.length} combinations)`, () => {
    for (const f of grid) {
      const p = scorer.score(f);
      expect(Number.isInteger(p.score)).toBe(true);
      expect(p.score).toBeGreaterThanOrEqual(0);
      expect(p.score).toBeLessThanOrEqual(100);
      expect(p.tier).toBe(tierFor(p.score));
      if (f.kev) expect(TIER_RANK[p.tier]).toBeGreaterThanOrEqual(TIER_RANK.high);
      if (f.malicious) expect(p.tier).toBe('critical');
    }
  });

  it('higher CVSS never lowers the score', () => {
    const known = cvssValues.filter((x): x is number => x !== undefined);
    for (const f of grid) for (let i = 0; i + 1 < known.length; i++) expectNotLower({ ...f, cvss: known[i]! }, { ...f, cvss: known[i + 1]! });
  });
  it('higher EPSS never lowers the score', () => {
    const known = epssValues.filter((x): x is number => x !== undefined);
    for (const f of grid) for (let i = 0; i + 1 < known.length; i++) expectNotLower({ ...f, epss: known[i]! }, { ...f, epss: known[i + 1]! });
  });
  it('KEV never lowers the score', () => { for (const f of grid) expectNotLower({ ...f, kev: false }, { ...f, kev: true }); });
  it('internet exposure never lowers the score', () => { for (const f of grid) expectNotLower({ ...f, internetFacing: false }, { ...f, internetFacing: true }); });
  it('prod >= staging >= dev', () => {
    for (const f of grid) {
      expectNotLower({ ...f, environment: 'dev' }, { ...f, environment: 'staging' });
      expectNotLower({ ...f, environment: 'staging' }, { ...f, environment: 'prod' });
    }
  });
  it('direct and malicious never lower the score', () => {
    for (const f of grid) {
      expectNotLower({ ...f, direct: false }, { ...f, direct: true });
      expectNotLower({ ...f, malicious: false }, { ...f, malicious: true });
    }
  });
});

describe('priorityFactors', () => {
  it('builds factors from advisory, asset and target', () => {
    expect(priorityFactors(ADV_LOG4J, sampleAsset('log4j-core', '2.14.1', 'maven'), sampleTarget())).toEqual({
      cvss: 10, epss: 0.97, kev: true, internetFacing: true, environment: 'prod', direct: true, malicious: false,
    });
    const transitive = sampleAsset('lodash', '4.17.20', 'npm', { location: { targetId: 't', direct: false } });
    expect(priorityFactors({ ...ADV_LODASH, cvss: [{ version: '3.1', score: 7.2, vector: '' }, { version: '4.0', score: 8.1, vector: '' }] }, transitive, { internetFacing: false, environment: 'dev' }))
      .toEqual({ cvss: 8.1, kev: false, internetFacing: false, environment: 'dev', direct: false, malicious: false });
  });
});
