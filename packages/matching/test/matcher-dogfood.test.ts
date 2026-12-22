import { describe, expect, it } from 'vitest';
import { sampleAsset, sampleSbom, ADV_LODASH } from '@cvecatcher/contracts/fakes';
import { DefaultMatcher } from '../src/index.js';

describe('dogfood regressions (contracts v0.3)', () => {
  it('reports one candidate per (asset, advisory) even when several source records overlap', () => {
    const adv = { ...ADV_LODASH, affected: [
      { ...ADV_LODASH.affected[0]!, origin: 'GHSA-35jh-r3h4-6jhm' },
      { ...ADV_LODASH.affected[0]!, origin: 'OSV-X' },
    ] };
    const hits = new DefaultMatcher().match(sampleSbom([sampleAsset('lodash', '4.17.20')]), [adv]);
    expect(hits).toHaveLength(1);
  });
  it('a wider range from another record still matches (union, not last-wins)', () => {
    const narrow = { ecosystem: 'npm' as const, packageName: 'lodash', origin: 'B', ranges: [{ type: 'SEMVER' as const, events: [{ introduced: '4.17.21' }, { fixed: '4.17.22' }] }] };
    const adv = { ...ADV_LODASH, affected: [narrow, { ...ADV_LODASH.affected[0]!, origin: 'A' }] };
    expect(new DefaultMatcher().match(sampleSbom([sampleAsset('lodash', '4.17.20')]), [adv])).toHaveLength(1);
  });
  it('never matches assets without an exact version', () => {
    const a = { ...sampleAsset('lodash', '4.17.20'), versionStatus: 'range' as const };
    expect(new DefaultMatcher().match(sampleSbom([a]), [ADV_LODASH])).toEqual([]);
  });
});

describe('dev-only scoring factor (contracts v0.3)', () => {
  it('lowers dev-only findings, but never KEV or malicious ones', async () => {
    const { DefaultScorer, SCORE_WEIGHTS } = await import('../src/index.js');
    const s = new DefaultScorer();
    const base = { cvss: 9.8, kev: false, internetFacing: false, environment: 'prod' as const, direct: true, malicious: false };
    expect(s.score(base).score - s.score({ ...base, devOnly: true }).score).toBe(SCORE_WEIGHTS.devOnlyPenalty);
    expect(s.score({ ...base, kev: true, devOnly: true }).score).toBe(s.score({ ...base, kev: true }).score);
    expect(s.score({ ...base, malicious: true, devOnly: true }).score).toBe(s.score({ ...base, malicious: true }).score);
  });
});
