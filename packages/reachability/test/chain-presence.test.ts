import { describe, expect, it } from 'vitest';
import { sampleFinding, tenantContext, ADV_LODASH, StubReachabilityAnalyzer } from '@cvecatcher/contracts/fakes';
import { runReachabilityChain } from '../src/index.js';

const req = { ctx: tenantContext(), finding: sampleFinding(), advisory: ADV_LODASH };

describe('presence-based triage (dogfood: npm findings stalled in NEEDS_HUMAN)', () => {
  it('no supporting analyzer -> affected (presence) by default, needs_human when configured', async () => {
    const goOnly = new StubReachabilityAnalyzer('govulncheck', () => null, false);
    const v = await runReachabilityChain([goOnly], req);
    expect(v).toMatchObject({ verdict: 'affected', analyzer: 'presence', confidence: 0.5, source: 'deterministic' });
    expect((await runReachabilityChain([goOnly], req, { unanalyzed: 'needs_human' })).verdict).toBe('needs_human');
  });
  it('analyzers that ran but were inconclusive still -> needs_human', async () => {
    const inconclusive = new StubReachabilityAnalyzer('govulncheck', () => null, true);
    expect((await runReachabilityChain([inconclusive], req)).verdict).toBe('needs_human');
  });
});
