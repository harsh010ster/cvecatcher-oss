import { describe, expect, it } from 'vitest';
import { FakeAiProvider, FakeRedactor, InMemoryAiCallLog, InMemoryVerdictCache, fixedClock, RecordingLogger, sampleTenant, InMemoryTenantRepository } from '@cvecatcher/contracts/fakes';
import type { Redactor, SnippetBundle } from '@cvecatcher/contracts';
import {
  AiBudgetGuard, PgAiCallLog, PgVerdictCache, estimateTokens, runCachedAiCall, staticBudget, tenantRepositoryBudget,
  type AiCallDeps, type CachedAiCallSpec,
} from '../../src/cache/index.js';
import { loadPrompt } from '../../src/prompts/index.js';
import { sharedDb } from './helpers.js';

const bundle: SnippetBundle = { files: [{ path: 'src/a.ts', startLine: 1, content: 'import _ from "lodash"; // ops@acme.io' }], notes: ['n'] };
const answer = { breaking: false, areas: [], confidence: 0.9 };

async function spec(over: Partial<CachedAiCallSpec> = {}): Promise<CachedAiCallSpec> {
  return {
    tenantId: 't-flow', purpose: 'release-risk', logger: new RecordingLogger(), prompt: await loadPrompt('release-risk.v1'),
    bundle, limits: { maxFiles: 5, maxBytes: 20_000 }, subject: { advisoryId: 'release-risk', purlOrCpe: 'lodash@1->2' }, maxOutputTokens: 100, ...over,
  };
}

function deps(over: Partial<AiCallDeps> = {}): AiCallDeps & { provider: FakeAiProvider; callLog: InMemoryAiCallLog } {
  return {
    provider: new FakeAiProvider('anthropic-api', () => answer),
    redactor: new FakeRedactor(), cache: new InMemoryVerdictCache(), callLog: new InMemoryAiCallLog(),
    budget: staticBudget(1_000_000), clock: fixedClock('2026-05-05T00:00:00.000Z'), ...over,
  } as AiCallDeps & { provider: FakeAiProvider; callLog: InMemoryAiCallLog };
}

describe('runCachedAiCall', () => {
  it('second identical call is a cache hit with zero provider calls (in-memory fakes)', async () => {
    const d = deps();
    const first = await runCachedAiCall(d, await spec());
    const second = await runCachedAiCall(d, await spec());
    expect(first.status).toBe('called');
    expect(second.status).toBe('cached');
    expect(d.provider.requests).toHaveLength(1);
    if (first.status === 'called' && second.status === 'cached') expect(second.answer).toEqual(first.answer);
    expect(d.callLog.records.map((r) => [r.cacheHit, r.inputTokens + r.outputTokens])).toEqual([[false, 120], [true, 0]]);
  });

  it('second identical call is a cache hit with zero provider calls (Postgres cache + call log)', async () => {
    const db = await sharedDb();
    const d = deps({ cache: new PgVerdictCache(db), callLog: new PgAiCallLog(db) });
    const s = await spec({ tenantId: 't-flow-pg' });
    expect((await runCachedAiCall(d, s)).status).toBe('called');
    expect((await runCachedAiCall(d, s)).status).toBe('cached');
    expect(d.provider.requests).toHaveLength(1);
    expect(await d.callLog.tokensUsedThisMonth('t-flow-pg', '2026-05-30T00:00:00Z')).toBe(120);
    const rows = await db.withTenant('t-flow-pg', (sql) => sql.query<{ cache_hit: boolean }>(`SELECT cache_hit FROM ai_calls ORDER BY id`));
    expect(rows.rows.map((r) => r.cache_hit)).toEqual([false, true]);
  });

  it('only sends redacted input and never puts prompt text in the call log or cache', async () => {
    const d = deps();
    await runCachedAiCall(d, await spec());
    const req = d.provider.requests[0]!;
    expect(req.input.__redacted).toBe(true);
    expect(req.input.files[0]!.content).not.toContain('ops@acme.io');
    const prompt = await loadPrompt('release-risk.v1');
    expect(JSON.stringify(d.callLog.records)).not.toContain(prompt.system.slice(0, 40));
    expect(JSON.stringify(d.callLog.records)).not.toContain('lodash');
  });

  it('keys the cache on content, prompt version and model id', async () => {
    const d = deps();
    await runCachedAiCall(d, await spec());
    await runCachedAiCall(d, await spec({ bundle: { ...bundle, notes: ['other'] } }));
    await runCachedAiCall({ ...d, provider: new FakeAiProvider('anthropic-api', () => answer, 'fake-model-2') }, await spec());
    expect(d.provider.requests).toHaveLength(2);
    expect(d.callLog.records.filter((r) => !r.cacheHit)).toHaveLength(3);
  });

  it('never sends when redaction fails', async () => {
    const failing: Redactor = { redact: async () => ({ ok: false, reason: 'bundle too large' }) };
    const d = deps({ redactor: failing });
    expect(await runCachedAiCall(d, await spec())).toEqual({ status: 'redaction_failed', reason: 'bundle too large' });
    expect(d.provider.requests).toHaveLength(0);
    expect(d.callLog.records).toHaveLength(0);
  });

  it('is disabled with no provider or the "disabled" provider', async () => {
    expect((await runCachedAiCall(deps({ provider: null }), await spec())).status).toBe('disabled');
    const disabled = new FakeAiProvider('disabled', () => answer);
    expect((await runCachedAiCall(deps({ provider: disabled }), await spec())).status).toBe('disabled');
  });

  it('refuses calls beyond the monthly budget but still serves cache hits', async () => {
    const d = deps({ budget: staticBudget(150) });
    expect((await runCachedAiCall(d, await spec())).status).toBe('over_budget');
    expect(d.provider.requests).toHaveLength(0);

    const big = deps({ budget: staticBudget(10_000) });
    expect((await runCachedAiCall(big, await spec())).status).toBe('called');
    // Cache hits cost nothing, even once the budget is 1 token.
    expect((await runCachedAiCall({ ...big, budget: staticBudget(1) }, await spec())).status).toBe('cached');
    const zero = deps({ budget: staticBudget(0) });
    const out = await runCachedAiCall(zero, await spec());
    expect(out).toMatchObject({ status: 'over_budget', reason: 'ai_disabled' });
  });

  it('records but does not cache schema-invalid output', async () => {
    const d = deps({ provider: new FakeAiProvider('anthropic-api', () => ({ breaking: 'maybe' })) });
    const first = await runCachedAiCall(d, await spec());
    expect(first.status).toBe('invalid_output');
    expect((await runCachedAiCall(d, await spec())).status).toBe('invalid_output');
    expect(d.provider.requests).toHaveLength(2);
    expect(d.callLog.records).toHaveLength(2);
  });

  it('logs no source code or prompt text', async () => {
    const logger = new RecordingLogger();
    await runCachedAiCall(deps(), await spec({ logger }));
    const text = JSON.stringify(logger.lines);
    expect(text).not.toContain('import _ from');
    expect(text).not.toContain('ops@acme.io');
  });
});

describe('budget', () => {
  it('guards on used + estimate against the tenant budget', async () => {
    const log = new InMemoryAiCallLog();
    await log.record({ tenantId: 't-b', purpose: 'reachability', provider: 'anthropic-api', modelId: 'm', promptVersion: 'v', promptHash: 'p', inputHash: 'i', inputTokens: 900, outputTokens: 0, cacheHit: false, at: '2026-05-01T00:00:00Z' });
    const g = new AiBudgetGuard(staticBudget(1000), log);
    expect(await g.check('t-b', '2026-05-02T00:00:00Z', 100)).toEqual({ ok: true, used: 900, budget: 1000 });
    expect(await g.check('t-b', '2026-05-02T00:00:00Z', 101)).toMatchObject({ ok: false, reason: 'budget_exhausted' });
    expect(await g.check('t-b', '2026-06-02T00:00:00Z', 1000)).toMatchObject({ ok: true, used: 0 });
  });

  it('reads Tenant.aiTokenBudget and fails closed for unknown tenants', async () => {
    const repo = new InMemoryTenantRepository();
    await repo.upsert(sampleTenant({ id: 't-known', aiTokenBudget: 5000 }));
    const b = tenantRepositoryBudget(repo);
    expect(await b.monthlyTokens('t-known')).toBe(5000);
    expect(await b.monthlyTokens('t-unknown')).toBe(0);
  });

  it('estimates pessimistically', () => {
    expect(estimateTokens('abcd'.repeat(10), 50)).toBe(60);
  });
});
