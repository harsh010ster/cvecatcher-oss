import { describe, expect, it } from 'vitest';
import {
  FakeAiProvider, FakeRedactor, InMemoryAiCallLog, InMemoryVerdictCache, SimpleSemverScheme, fixedClock, tenantContext,
} from '@cvecatcher/contracts/fakes';
import type { Redactor, StructuredAiRequest } from '@cvecatcher/contracts';
import { PgAiCallLog, PgVerdictCache, staticBudget } from '../../src/cache/index.js';
import { AiReleaseRiskClassifier, naiveBumpType, type AiReleaseRiskOptions } from '../../src/release-risk/index.js';
import { sharedDb } from '../cache/helpers.js';

const notes = '## 5.0.0\n- BREAKING: removed `legacyParse()`\n- default timeout is now 10s\n- thanks to dev@acme.io';
const input = { packageName: 'acme-lib', from: '4.2.0', to: '5.0.0', notes };

function setup(respond: (req: StructuredAiRequest) => unknown = () => ({ breaking: true, areas: ['removed API: legacyParse()', 'default changed: timeout'], confidence: 0.9 }), over: Partial<AiReleaseRiskOptions> = {}) {
  const provider = new FakeAiProvider('anthropic-api', respond);
  const callLog = new InMemoryAiCallLog();
  const opts: AiReleaseRiskOptions = {
    provider, redactor: new FakeRedactor(), cache: new InMemoryVerdictCache(), callLog, budget: staticBudget(100_000),
    clock: fixedClock('2026-07-01T00:00:00.000Z'), ...over,
  };
  return { classifier: new AiReleaseRiskClassifier(opts), provider, callLog };
}

describe('AiReleaseRiskClassifier', () => {
  it('classifies via AI with provenance, sorted areas and redacted input', async () => {
    const { classifier, provider, callLog } = setup();
    const r = await classifier.classify(tenantContext(), input);
    expect(r).toEqual({ breaking: true, areas: ['default changed: timeout', 'removed API: legacyParse()'], confidence: 0.9, source: 'ai', modelId: 'fake-model-1', promptHash: expect.stringMatching(/^[0-9a-f]{64}$/) });
    const sent = provider.requests[0]!;
    expect(sent.purpose).toBe('release-risk');
    expect(sent.promptVersion).toBe('release-risk.v1.md');
    expect(sent.input.files[0]!.content).not.toContain('dev@acme.io');
    expect(sent.input.notes).toContain('upgrade: 4.2.0 -> 5.0.0 (major bump)');
    expect(callLog.records).toEqual([expect.objectContaining({ purpose: 'release-risk', cacheHit: false, promptVersion: 'release-risk.v1.md' })]);
    expect(callLog.records[0]!.findingId).toBeUndefined();
  });

  it('second identical call is a cache hit with zero provider calls', async () => {
    const { classifier, provider, callLog } = setup();
    const a = await classifier.classify(tenantContext(), input);
    const b = await classifier.classify(tenantContext(), input);
    expect(b).toEqual(a);
    expect(provider.requests).toHaveLength(1);
    expect(callLog.records.map((r) => r.cacheHit)).toEqual([false, true]);
  });

  it('second identical call is a cache hit with Postgres-backed cache and call log', async () => {
    const db = await sharedDb();
    const { classifier, provider } = setup(undefined, { cache: new PgVerdictCache(db), callLog: new PgAiCallLog(db) });
    const ctx = tenantContext('t-rr-pg');
    await classifier.classify(ctx, input);
    await classifier.classify(ctx, input);
    expect(provider.requests).toHaveLength(1);
  });

  it.each([
    ['AI disabled (no provider)', { provider: null }],
    ['AI disabled ("disabled" provider)', { provider: new FakeAiProvider('disabled', () => ({})) }],
    ['out of budget', { budget: staticBudget(10) }],
    ['zero budget', { budget: staticBudget(0) }],
    ['redaction failure', { redactor: { redact: async () => ({ ok: false as const, reason: 'nope' }) } satisfies Redactor }],
  ] as const)('falls back to source "none" when %s', async (_name, over) => {
    const { classifier, provider } = setup(undefined, over as Partial<AiReleaseRiskOptions>);
    expect(await classifier.classify(tenantContext(), input)).toEqual({ breaking: true, areas: [], confidence: 0, source: 'none' });
    expect(await classifier.classify(tenantContext(), { ...input, to: '4.3.0' })).toEqual({ breaking: false, areas: [], confidence: 0, source: 'none' });
    expect(provider.requests).toHaveLength(0);
  });

  it('falls back on empty notes and on malformed output', async () => {
    const empty = setup();
    expect(await empty.classifier.classify(tenantContext(), { ...input, to: '4.2.1', notes: '  ' })).toMatchObject({ source: 'none', breaking: false, confidence: 0 });
    expect(empty.provider.requests).toHaveLength(0);
    const bad = setup(() => ({ breaking: 'no' }));
    expect(await bad.classifier.classify(tenantContext(), { ...input, to: '4.2.1' })).toEqual({ breaking: false, areas: [], confidence: 0, source: 'none' });
    expect(bad.callLog.records).toHaveLength(1);
  });

  it('truncates long notes to the 20 KB limit instead of failing redaction', async () => {
    const { classifier, provider } = setup(() => ({ breaking: false, areas: [], confidence: 0.85 }));
    const long = Array.from({ length: 3000 }, (_, i) => `- fix ${i}: small internal change`).join('\n');
    const r = await classifier.classify(tenantContext(), { ...input, to: '4.2.1', notes: long });
    expect(r.source).toBe('ai');
    const sent = provider.requests[0]!;
    expect(new TextEncoder().encode(sent.input.files[0]!.content).length).toBeLessThanOrEqual(20_000);
    expect(sent.input.notes).toContain('release notes were truncated');
  });

  it('uses an injected VersionScheme.bumpType', async () => {
    const scheme = new SimpleSemverScheme();
    const { classifier } = setup(undefined, { provider: null, bumpType: (a, b) => scheme.bumpType(a, b) });
    expect((await classifier.classify(tenantContext(), { ...input, from: '1.2.3', to: '2.0.0' })).breaking).toBe(true);
    const throwing = setup(undefined, { provider: null, bumpType: () => { throw new Error('invalid'); } });
    expect((await throwing.classifier.classify(tenantContext(), input)).breaking).toBe(true);
  });
});

describe('naiveBumpType', () => {
  it.each([
    ['1.2.3', '1.2.4', 'patch'], ['1.2.3', '1.3.0', 'minor'], ['1.2.3', '2.0.0', 'major'], ['v1.2', 'v1.2.9', 'patch'],
    ['1.0.0-rc.1', '1.0.0', 'patch'], ['1.3.0', '1.2.0', 'major'], ['banana', '1.0.0', 'major'],
  ] as const)('%s -> %s = %s', (a, b, expected) => {
    expect(naiveBumpType(a, b)).toBe(expected);
  });
});
