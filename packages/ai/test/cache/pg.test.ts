import { describe, expect, it } from 'vitest';
import { verdictCacheConformance } from '@cvecatcher/contracts/conformance';
import type { AiCallRecord } from '@cvecatcher/contracts';
import { createPgliteDb, migrate } from '@cvecatcher/platform-core';
import { AI_MIGRATIONS_DIR, PgAiCallLog, PgVerdictCache, utcMonthWindow } from '../../src/cache/index.js';
import { sharedDb } from './helpers.js';

verdictCacheConformance('PgVerdictCache', async () => new PgVerdictCache(await sharedDb()));

function rec(over: Partial<AiCallRecord> = {}): AiCallRecord {
  return {
    tenantId: 't-log', purpose: 'reachability', findingId: 'f-1', provider: 'anthropic-api', modelId: 'm-1',
    promptVersion: 'reachability.v1.md', promptHash: 'ph', inputHash: 'ih', inputTokens: 100, outputTokens: 20,
    cacheHit: false, at: '2026-03-15T10:00:00.000Z', ...over,
  };
}

describe('migration ai_0100_ai.sql', () => {
  it('is named per convention and applies idempotently', async () => {
    const db = await createPgliteDb();
    expect(await migrate(db, [AI_MIGRATIONS_DIR])).toEqual(['ai_0100_ai.sql']);
    expect(await migrate(db, [AI_MIGRATIONS_DIR])).toEqual([]);
    await db.close();
  });

  it('forces RLS on both tables', async () => {
    const db = await sharedDb();
    const { rows } = await db.admin((sql) => sql.query<{ relname: string; relrowsecurity: boolean; relforcerowsecurity: boolean }>(
      `SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname IN ('verdict_cache', 'ai_calls') ORDER BY relname`));
    expect(rows).toEqual([
      { relname: 'ai_calls', relrowsecurity: true, relforcerowsecurity: true },
      { relname: 'verdict_cache', relrowsecurity: true, relforcerowsecurity: true },
    ]);
  });

  it('has no column that could hold prompt text or model input', async () => {
    const db = await sharedDb();
    const { rows } = await db.admin((sql) => sql.query<{ column_name: string }>(
      `SELECT column_name FROM information_schema.columns WHERE table_name = 'ai_calls' ORDER BY column_name`));
    const cols = rows.map((r) => r.column_name);
    expect(cols).toEqual(['at', 'cache_hit', 'finding_id', 'id', 'input_hash', 'input_tokens', 'model_id', 'output_tokens',
      'prompt_hash', 'prompt_version', 'provider', 'purpose', 'tenant_id']);
  });

  it('keeps ai_calls append-only for the app role', async () => {
    const db = await sharedDb();
    await new PgAiCallLog(db).record(rec({ tenantId: 't-append' }));
    await expect(db.withTenant('t-append', (sql) => sql.query(`UPDATE ai_calls SET input_tokens = 0`))).rejects.toThrow(/permission denied/);
    await expect(db.withTenant('t-append', (sql) => sql.query(`DELETE FROM ai_calls`))).rejects.toThrow(/permission denied/);
  });
});

describe('PgVerdictCache', () => {
  it('overwrites on put and isolates tenants through RLS', async () => {
    const db = await sharedDb();
    const c = new PgVerdictCache(db);
    await c.put('t-c1', 'key', { n: 1 });
    await c.put('t-c1', 'key', { n: 2 });
    expect(await c.get('t-c1', 'key')).toEqual({ n: 2 });
    expect(await c.get('t-c2', 'key')).toBeNull();
    const visible = await db.withTenant('t-c2', (sql) => sql.query(`SELECT * FROM verdict_cache WHERE tenant_id = 't-c1'`));
    expect(visible.rows).toEqual([]);
    await expect(db.withTenant('t-c2', (sql) => sql.query(`INSERT INTO verdict_cache (tenant_id, cache_key, value) VALUES ('t-c1', 'x', '{}')`)))
      .rejects.toThrow(/row-level security/);
  });

  it('round-trips nested values', async () => {
    const c = new PgVerdictCache(await sharedDb());
    const v = { output: { verdict: 'affected', evidence: [{ kind: 'note', detail: 'x' }], confidence: 0.9 }, modelId: 'm', promptHash: 'p' };
    await c.put('t-c3', 'k', v);
    expect(await c.get('t-c3', 'k')).toEqual(v);
  });
});

describe('PgAiCallLog', () => {
  it('sums tokens per tenant within the UTC calendar month', async () => {
    const log = new PgAiCallLog(await sharedDb());
    await log.record(rec({ tenantId: 't-sum', at: '2026-03-01T00:00:00.000Z' }));
    await log.record(rec({ tenantId: 't-sum', at: '2026-03-31T23:59:59.999Z', inputTokens: 5, outputTokens: 5, findingId: undefined }));
    await log.record(rec({ tenantId: 't-sum', at: '2026-02-28T23:59:59.999Z' }));
    await log.record(rec({ tenantId: 't-sum', at: '2026-04-01T00:00:00.000Z' }));
    await log.record(rec({ tenantId: 't-sum-other', at: '2026-03-10T00:00:00.000Z' }));
    await log.record(rec({ tenantId: 't-sum', at: '2026-03-10T00:00:00.000Z', inputTokens: 0, outputTokens: 0, cacheHit: true }));
    expect(await log.tokensUsedThisMonth('t-sum', '2026-03-20T12:00:00.000Z')).toBe(130);
    expect(await log.tokensUsedThisMonth('t-sum', '2026-04-02T00:00:00.000Z')).toBe(120);
    expect(await log.tokensUsedThisMonth('t-nobody', '2026-03-20T12:00:00.000Z')).toBe(0);
  });

  it('computes month windows across year ends', () => {
    expect(utcMonthWindow('2026-12-31T23:00:00Z')).toEqual({ start: '2026-12-01T00:00:00.000Z', end: '2027-01-01T00:00:00.000Z' });
    expect(() => utcMonthWindow('not a date')).toThrow();
  });
});
