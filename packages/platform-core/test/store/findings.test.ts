import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { InvalidTransitionError, TenantIsolationError, type Finding, type FindingState } from '@cvecatcher/contracts';
import { findingRepositoryConformance } from '@cvecatcher/contracts/conformance';
import { fixedClock, sampleAsset, sampleFinding, tenantContext } from '@cvecatcher/contracts/fakes';
import { FindingNotFoundError, FindingStateChangeError, PgFindingRepository } from '../../src/store/index.js';
import type { Db } from '../../src/runtime/db.js';
import { freshDb } from '../tenancy/db-fixture.js';

findingRepositoryConformance('PgFindingRepository (PGlite)', async () => new PgFindingRepository(await freshDb()));

const ctx = tenantContext('t-acme');
let db: Db;
beforeEach(async () => { db = await freshDb(); });
afterEach(async () => { await db.close(); });

function findingN(i: number, state: FindingState = 'NEW', tenantId = 't-acme'): Finding {
  const base = sampleFinding(sampleAsset(`pkg-${String(i).padStart(3, '0')}`, '1.0.0'));
  return { ...base, id: `f-${String(i).padStart(3, '0')}`, tenantId, state };
}

describe('PgFindingRepository', () => {
  it('stores the full body and projects indexed columns', async () => {
    const repo = new PgFindingRepository(db);
    const f = sampleFinding();
    await repo.upsert(ctx, f);
    expect(await repo.get(ctx, f.id)).toEqual(f);
    const { rows } = await db.withTenant('t-acme', (sql) => sql.query(`SELECT advisory_id, asset_id, target_id, team_id, state, priority_score, priority_tier FROM findings`));
    expect(rows).toEqual([{ advisory_id: f.advisoryId, asset_id: f.asset.id, target_id: 'tgt-payments', team_id: 'payments', state: 'NEW', priority_score: 60, priority_tier: 'high' }]);
  });

  it('upsert replaces content but refuses to change state', async () => {
    const repo = new PgFindingRepository(db);
    const f = sampleFinding();
    await repo.upsert(ctx, f);
    await repo.upsert(ctx, { ...f, priority: { ...f.priority, score: 90, tier: 'critical' } });
    expect((await repo.get(ctx, f.id))?.priority.tier).toBe('critical');
    await expect(repo.upsert(ctx, { ...f, state: 'AFFECTED' })).rejects.toBeInstanceOf(FindingStateChangeError);
    expect((await repo.get(ctx, f.id))?.state).toBe('NEW');
    await expect(repo.upsert(tenantContext('t-other'), f)).rejects.toBeInstanceOf(TenantIsolationError);
  });

  it('transition validates, applies patch, keeps identity and stamps updatedAt from the clock', async () => {
    const repo = new PgFindingRepository(db, fixedClock('2026-05-05T05:05:05.000Z'));
    const f = sampleFinding();
    await repo.upsert(ctx, f);
    const g = await repo.transition(ctx, f.id, 'AFFECTED', { id: 'hijack', tenantId: 't-other', createdAt: '1999-01-01T00:00:00Z', owner: { ...f.owner, teamId: 'platform' } });
    expect(g).toMatchObject({ id: f.id, tenantId: 't-acme', state: 'AFFECTED', createdAt: f.createdAt, updatedAt: '2026-05-05T05:05:05.000Z' });
    expect(g.owner.teamId).toBe('platform');
    expect(await repo.get(ctx, f.id)).toEqual(g);
    const { rows } = await db.withTenant('t-acme', (sql) => sql.query(`SELECT state, team_id FROM findings`));
    expect(rows).toEqual([{ state: 'AFFECTED', team_id: 'platform' }]);
    await expect(repo.transition(ctx, f.id, 'NEW')).rejects.toBeInstanceOf(InvalidTransitionError);
    await expect(repo.transition(ctx, 'nope', 'AFFECTED')).rejects.toBeInstanceOf(FindingNotFoundError);
    expect((await repo.transition(ctx, f.id, 'FIXED', { updatedAt: '2026-06-01T00:00:00.000Z' })).updatedAt).toBe('2026-06-01T00:00:00.000Z');
  });

  it('serialises concurrent transitions (FOR UPDATE): exactly one wins from the same state', async () => {
    const repo = new PgFindingRepository(db);
    const f = sampleFinding();
    await repo.upsert(ctx, f);
    const results = await Promise.allSettled([repo.transition(ctx, f.id, 'AFFECTED'), repo.transition(ctx, f.id, 'NEEDS_HUMAN')]);
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
  });

  it('paginates listByState with a keyset cursor', async () => {
    const repo = new PgFindingRepository(db);
    for (let i = 24; i >= 0; i--) await repo.upsert(ctx, findingN(i, i % 5 === 0 ? 'NEEDS_HUMAN' : 'NEW'));
    await repo.upsert(tenantContext('t-other'), findingN(100, 'NEW', 't-other'));
    const seen: string[] = [];
    let cursor: string | undefined;
    let pages = 0;
    for (;;) {
      const page = await repo.listByState(ctx, ['NEW', 'NEEDS_HUMAN'], { limit: 7, ...(cursor ? { cursor } : {}) });
      pages++;
      seen.push(...page.items.map((f) => f.id));
      expect(page.items.length).toBeLessThanOrEqual(7);
      if (!page.cursor) break;
      cursor = page.cursor;
    }
    expect(pages).toBe(4);
    expect(seen).toEqual(Array.from({ length: 25 }, (_, i) => `f-${String(i).padStart(3, '0')}`));

    const exact = await repo.listByState(ctx, ['NEEDS_HUMAN'], { limit: 5 });
    expect(exact.items.map((f) => f.id)).toEqual(['f-000', 'f-005', 'f-010', 'f-015', 'f-020']);
    expect(exact.cursor).toBeNull(); // exactly one full page: no phantom next page
    expect((await repo.listByState(ctx, ['FIXED'])).items).toEqual([]);
    expect(await repo.listByState(ctx, [])).toEqual({ items: [], cursor: null });
    expect((await repo.listByState(ctx, ['NEW'], { limit: 0 })).items).toHaveLength(1); // clamped to >= 1
  });

  it('counts by state with every state present', async () => {
    const repo = new PgFindingRepository(db);
    await repo.upsert(ctx, findingN(1));
    await repo.upsert(ctx, findingN(2));
    await repo.upsert(ctx, findingN(3, 'AFFECTED'));
    await repo.upsert(tenantContext('t-other'), findingN(4, 'FIXED', 't-other'));
    expect(await repo.countByState(ctx)).toEqual({ NEW: 2, NOT_AFFECTED: 0, AFFECTED: 1, NEEDS_HUMAN: 0, FIX_AVAILABLE: 0, PR_OPEN: 0, AUTO_MERGED: 0, AWAITING_REVIEW: 0, FIXED: 0 });
  });
});
