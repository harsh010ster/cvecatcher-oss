import { describe, expect, it } from 'vitest';
import {
  ADV_LODASH, ADV_REQUESTS, FakeAiProvider, FakeRedactor, InMemoryAiCallLog, InMemoryVerdictCache, RecordingLogger,
  fixedClock, sampleAsset, sampleFinding, tenantContext,
} from '@cvecatcher/contracts/fakes';
import { FactoryRegistry, type ReachabilityAnalyzer, type ReachabilityKey, type ReachabilityRequest, type Redactor, type StructuredAiRequest } from '@cvecatcher/contracts';
import { staticBudget } from '../../src/cache/index.js';
import { AiReachabilityAnalyzer, InMemoryCheckoutReader, type AiReachabilityOptions, type ReachabilityOutputV1 } from '../../src/reachability/index.js';

const checkout = new InMemoryCheckoutReader({
  'src/render.ts': `import _ from 'lodash';\n// maintainer: dev@acme.io\nexport const render = (userInput: string) => _.template(userInput)();`,
  'src/plain.ts': `export const x = 1;`,
});

const affected: ReachabilityOutputV1 = {
  verdict: 'affected', confidence: 0.92,
  evidence: [{ kind: 'call_path', file: 'src/render.ts', line: 3, detail: 'user input reaches _.template' }],
};

function setup(respond: (req: StructuredAiRequest) => unknown = () => affected, over: Partial<AiReachabilityOptions> = {}) {
  const provider = new FakeAiProvider('anthropic-api', respond);
  const callLog = new InMemoryAiCallLog();
  const opts: AiReachabilityOptions = {
    provider, redactor: new FakeRedactor(), cache: new InMemoryVerdictCache(), callLog, budget: staticBudget(100_000),
    clock: fixedClock('2026-02-10T00:00:00.000Z'), checkout, ...over,
  };
  return { analyzer: new AiReachabilityAnalyzer(opts), provider, callLog };
}

function req(over: Partial<ReachabilityRequest> = {}): ReachabilityRequest {
  return { ctx: tenantContext(), finding: sampleFinding(), advisory: ADV_LODASH, checkoutPath: '/checkout', ...over };
}

describe('AiReachabilityAnalyzer', () => {
  it('registers under key "ai-reachability"', () => {
    const { analyzer } = setup();
    const reg = new FactoryRegistry<ReachabilityKey, ReachabilityAnalyzer>('reachability').register(analyzer);
    expect(reg.get('ai-reachability')).toBe(analyzer);
  });

  it('returns a labelled AI verdict built from redacted snippets', async () => {
    const { analyzer, provider, callLog } = setup();
    const v = await analyzer.analyze(req());
    expect(v).toMatchObject({ verdict: 'affected', confidence: 0.92, source: 'ai', analyzer: 'ai-reachability', modelId: 'fake-model-1' });
    expect(v!.evidence).toEqual([{ kind: 'call_path', file: 'src/render.ts', line: 3, detail: 'user input reaches _.template' }]);
    expect(v!.inputHash).toMatch(/^[0-9a-f]{64}$/);
    expect(v!.promptHash).toMatch(/^[0-9a-f]{64}$/);

    const sent = provider.requests[0]!;
    expect(sent.purpose).toBe('reachability');
    expect(sent.promptVersion).toBe('reachability.v1.md');
    expect(sent.input.files.map((f) => f.path)).toEqual(['src/render.ts']);
    expect(sent.input.files[0]!.content).not.toContain('dev@acme.io');
    expect(callLog.records).toEqual([expect.objectContaining({
      tenantId: 't-acme', purpose: 'reachability', findingId: sampleFinding().id, provider: 'anthropic-api', cacheHit: false,
      promptVersion: 'reachability.v1.md', inputTokens: 100, outputTokens: 20, at: '2026-02-10T00:00:00.000Z',
    })]);
  });

  it('second identical call is a cache hit with zero provider calls', async () => {
    const { analyzer, provider, callLog } = setup();
    const first = await analyzer.analyze(req());
    const second = await analyzer.analyze(req());
    expect(second).toEqual(first);
    expect(provider.requests).toHaveLength(1);
    expect(callLog.records.map((r) => r.cacheHit)).toEqual([false, true]);
    expect(await callLog.tokensUsedThisMonth('t-acme', '2026-02-28T00:00:00Z')).toBe(120);
  });

  it('cache is per tenant', async () => {
    const { analyzer, provider } = setup();
    await analyzer.analyze(req());
    await analyzer.analyze(req({ ctx: tenantContext('t-other') }));
    expect(provider.requests).toHaveLength(2);
  });

  it('turns confidence < 0.8 into needs_human (still labelled AI)', async () => {
    const { analyzer } = setup(() => ({ ...affected, confidence: 0.79 }));
    const v = await analyzer.analyze(req());
    expect(v).toMatchObject({ verdict: 'needs_human', source: 'ai', confidence: 0.79 });
    expect(v!.justification).toBeUndefined();
    expect(v!.evidence.at(-1)!.detail).toMatch(/below 0.8/);
  });

  it('accepts a confident not_affected with a VEX justification', async () => {
    const { analyzer } = setup(() => ({ verdict: 'not_affected', justification: 'vulnerable_code_cannot_be_controlled_by_adversary', confidence: 0.9, evidence: [{ kind: 'note', detail: 'constant template' }] }));
    expect(await analyzer.analyze(req())).toMatchObject({ verdict: 'not_affected', justification: 'vulnerable_code_cannot_be_controlled_by_adversary', source: 'ai' });
  });

  it('requires a justification for not_affected and treats "unknown" as needs_human', async () => {
    expect(await setup(() => ({ verdict: 'not_affected', confidence: 0.95, evidence: [] })).analyzer.analyze(req())).toMatchObject({ verdict: 'needs_human' });
    expect(await setup(() => ({ verdict: 'unknown', confidence: 0.95, evidence: [] })).analyzer.analyze(req())).toMatchObject({ verdict: 'needs_human' });
  });

  it('applies the threshold on cache hits too (cache holds the raw answer)', async () => {
    const cache = new InMemoryVerdictCache();
    const s = setup(() => ({ ...affected, confidence: 0.85 }), { cache });
    expect((await s.analyzer.analyze(req()))!.verdict).toBe('affected');
    const strict = new AiReachabilityAnalyzer({
      provider: s.provider, redactor: new FakeRedactor(), cache, callLog: s.callLog, budget: staticBudget(100_000),
      clock: fixedClock('2026-02-10T00:00:00.000Z'), checkout, confidenceThreshold: 0.9,
    });
    expect((await strict.analyze(req()))!.verdict).toBe('needs_human');
    expect(s.provider.requests).toHaveLength(1);
  });

  it('drops evidence file references that were not in the bundle', async () => {
    const { analyzer } = setup(() => ({ ...affected, evidence: [{ kind: 'call_path', file: 'src/invented.ts', line: 9, detail: 'calls template' }] }));
    const v = await analyzer.analyze(req());
    expect(v!.evidence[0]).toEqual({ kind: 'call_path', detail: 'calls template (unverified file reference dropped)' });
  });

  it('redaction failure gives needs_human and sends nothing', async () => {
    const failing: Redactor = { redact: async () => ({ ok: false, reason: 'unredactable content' }) };
    const { analyzer, provider, callLog } = setup(undefined, { redactor: failing });
    const v = await analyzer.analyze(req());
    expect(v).toMatchObject({ verdict: 'needs_human', confidence: 0, analyzer: 'ai-reachability' });
    expect(v!.source).not.toBe('ai');
    expect(provider.requests).toHaveLength(0);
    expect(callLog.records).toHaveLength(0);
  });

  it('exhausted budget gives needs_human without calling', async () => {
    const { analyzer, provider } = setup(undefined, { budget: staticBudget(50) });
    const v = await analyzer.analyze(req());
    expect(v).toMatchObject({ verdict: 'needs_human', confidence: 0 });
    expect(v!.evidence[0]!.detail).toMatch(/budget/);
    expect(provider.requests).toHaveLength(0);
  });

  it('malformed model output gives needs_human, recorded but not cached', async () => {
    const { analyzer, provider, callLog } = setup(() => ({ verdict: 'affected' }));
    expect(await analyzer.analyze(req())).toMatchObject({ verdict: 'needs_human', source: 'ai' });
    await analyzer.analyze(req());
    expect(provider.requests).toHaveLength(2);
    expect(callLog.records).toHaveLength(2);
  });

  it('is inconclusive (null) when no source file references the package', async () => {
    const { analyzer, provider } = setup();
    const finding = sampleFinding(sampleAsset('requests', '2.30.0', 'pypi'), ADV_REQUESTS);
    expect(await analyzer.analyze(req({ finding, advisory: ADV_REQUESTS }))).toBeNull();
    expect(provider.requests).toHaveLength(0);
  });

  it('does not support requests without a checkout or with AI disabled', async () => {
    const { analyzer } = setup();
    expect(analyzer.supports(req({ checkoutPath: undefined }))).toBe(false);
    expect(await analyzer.analyze(req({ checkoutPath: undefined }))).toBeNull();
    const off = setup(undefined, { provider: new FakeAiProvider('disabled', () => affected) });
    expect(off.analyzer.supports(req())).toBe(false);
    expect(await off.analyzer.analyze(req())).toBeNull();
    expect(setup(undefined, { provider: null }).analyzer.supports(req())).toBe(false);
  });

  it('logs no source code, personal data or prompt text', async () => {
    const ctx = tenantContext();
    const { analyzer } = setup();
    await analyzer.analyze(req({ ctx }));
    const lines = JSON.stringify((ctx.logger as RecordingLogger).lines);
    expect(lines).not.toContain('_.template(userInput)');
    expect(lines).not.toContain('dev@acme.io');
    expect(lines).not.toContain('security analyst');
  });
});
