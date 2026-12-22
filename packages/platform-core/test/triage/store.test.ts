import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { FindingNotFoundError, InvalidTransitionError, findingId, type Finding, type FindingState, type Suppression } from '@cvecatcher/contracts';
import { FakeTriageStore, fixedClock, sampleAsset, sampleFinding, tenantContext } from '@cvecatcher/contracts/fakes';
import { PgFindingRepository } from '../../src/store/index.js';
import { splitSql, type Db } from '../../src/runtime/db.js';
import { PgTriageStore, TriageValidationError, applySuppressions, actionableFindings, triageKey, TRIAGE_ANALYZER } from '../../src/triage/index.js';
import { freshDb } from '../tenancy/db-fixture.js';

const T = 't-acme';
const ctx = tenantContext(T);
const AT = '2026-11-29T10:00:00.000Z';
const LATER = '2026-12-10T00:00:00.000Z';
const MUCH_LATER = '2027-01-01T00:00:00.000Z';

let db: Db;
let findings: PgFindingRepository;
let store: PgTriageStore;

beforeEach(async () => {
  db = await freshDb();
  findings = new PgFindingRepository(db, fixedClock(AT));
  store = new PgTriageStore(db, findings);
});
afterEach(async () => { await db.close(); });

function make(name: string, state: FindingState = 'AFFECTED', over: { version?: string; team?: string; tenantId?: string; manifest?: string } = {}): Finding {
  const asset = { ...sampleAsset(name, over.version ?? '1.0.0', 'npm', over.manifest ? { location: { targetId: 'tgt-payments', manifestPath: over.manifest, direct: true } } : {}), tenantId: over.tenantId ?? T };
  const base = sampleFinding(asset);
  const team = over.team ?? 'payments';
  return { ...base, tenantId: over.tenantId ?? T, id: findingId(over.tenantId ?? T, base.advisoryId, asset.id, team), owner: { ...base.owner, teamId: team }, state };
}

async function seed(f: Finding, c = ctx): Promise<Finding> {
  await findings.upsert(c, f);
  return f;
}

const snooze = (until = LATER): Suppression => ({ kind: 'snooze', until, reason: 'waiting for the vendor', by: 'user-1', at: AT });
const risk = (until = LATER): Suppression => ({ kind: 'accepted-risk', until, reason: 'internal only', by: 'user-1', at: AT });
const notAffected = (): Suppression => ({ kind: 'not-affected', justification: 'vulnerable_code_not_in_execute_path', reason: 'we never call template()', by: 'user-1', at: AT });

describe('PgTriageStore: kinds', () => {
  it('snooze hides the finding until `until`, then it reappears', async () => {
    const f = await seed(make('a'));
    await store.suppress(ctx, f.id, snooze());
    expect((await store.suppressions(ctx, [f.id], AT)).get(f.id)).toEqual(snooze());
    expect((await store.suppressions(ctx, [f.id], '2026-12-09T23:59:59.000Z')).has(f.id)).toBe(true);
    expect((await store.suppressions(ctx, [f.id], LATER)).has(f.id)).toBe(false);
    expect((await findings.get(ctx, f.id))?.state).toBe('AFFECTED');
  });

  it('accepted risk holds until its review date, then needs review again', async () => {
    const f = await seed(make('a'));
    await store.suppress(ctx, f.id, risk());
    expect((await store.suppressions(ctx, [f.id], AT)).get(f.id)?.kind).toBe('accepted-risk');
    expect((await store.suppressions(ctx, [f.id], MUCH_LATER)).has(f.id)).toBe(false);
    expect((await findings.get(ctx, f.id))?.state).toBe('AFFECTED');
  });

  it('not-affected moves the finding to NOT_AFFECTED with a human verdict carrying the justification', async () => {
    const f = await seed(make('a', 'FIX_AVAILABLE'));
    await store.suppress(ctx, f.id, notAffected());
    const after = await findings.get(ctx, f.id);
    expect(after?.state).toBe('NOT_AFFECTED');
    expect(after?.verdict).toMatchObject({ verdict: 'not_affected', justification: 'vulnerable_code_not_in_execute_path', source: 'human', analyzer: TRIAGE_ANALYZER, actorRef: 'user-1', evidence: [] });
    expect(after?.updatedAt).toBe(AT);
    // never expires
    expect((await store.suppressions(ctx, [f.id], '2030-01-01T00:00:00.000Z')).get(f.id)?.kind).toBe('not-affected');
  });

  it('not-affected is refused where TRANSITIONS forbid it, and nothing is recorded', async () => {
    for (const state of ['PR_OPEN', 'AUTO_MERGED', 'FIXED'] as const) {
      const f = await seed(make(`x-${state}`, state));
      await expect(store.suppress(ctx, f.id, notAffected())).rejects.toBeInstanceOf(InvalidTransitionError);
      expect((await store.suppressions(ctx, [f.id], AT)).size).toBe(0);
      expect(await store.history(ctx, f.id, AT)).toEqual([]);
    }
  });

  it('not-affected on an already NOT_AFFECTED finding records the human decision', async () => {
    const f = await seed(make('a', 'NOT_AFFECTED'));
    await store.suppress(ctx, f.id, notAffected());
    expect((await findings.get(ctx, f.id))?.verdict?.justification).toBe('vulnerable_code_not_in_execute_path');
  });

  it('unsuppress of not-affected re-opens to NEW per TRANSITIONS and drops the triage verdict', async () => {
    const f = await seed(make('a', 'AFFECTED'));
    await store.suppress(ctx, f.id, notAffected());
    await store.unsuppress(ctx, f.id, 'user-2', LATER);
    const after = await findings.get(ctx, f.id);
    expect(after?.state).toBe('NEW');
    expect(after?.verdict).toBeUndefined();
    expect((await store.suppressions(ctx, [f.id], LATER)).size).toBe(0);
  });

  it('replacing not-affected with a snooze re-opens the finding', async () => {
    const f = await seed(make('a', 'AFFECTED'));
    await store.suppress(ctx, f.id, notAffected());
    await store.suppress(ctx, f.id, snooze());
    expect((await findings.get(ctx, f.id))?.state).toBe('NEW');
    expect((await store.suppressions(ctx, [f.id], AT)).get(f.id)?.kind).toBe('snooze');
  });

  it('unsuppress of a snooze leaves the state alone; unsuppress without a decision is a no-op', async () => {
    const f = await seed(make('a', 'AFFECTED'));
    await store.unsuppress(ctx, f.id, 'user-1', AT);
    await store.suppress(ctx, f.id, snooze());
    await store.unsuppress(ctx, f.id, 'user-1', AT);
    expect((await findings.get(ctx, f.id))?.state).toBe('AFFECTED');
    expect((await store.suppressions(ctx, [f.id], AT)).size).toBe(0);
  });

  it('validates input', async () => {
    const f = await seed(make('a'));
    const bad: Suppression[] = [
      { ...notAffected(), justification: undefined },
      { ...notAffected(), until: LATER },
      { ...snooze(), until: undefined },
      { ...snooze(), until: '2026-01-01T00:00:00.000Z' },
      { ...snooze(), justification: 'component_not_present' },
      { ...snooze(), reason: '  ' },
      { ...snooze(), reason: 'x'.repeat(2001) },
      { ...snooze(), kind: 'ignore' as Suppression['kind'] },
      { ...snooze(), by: '' },
    ];
    for (const s of bad) await expect(store.suppress(ctx, f.id, s)).rejects.toBeInstanceOf(TriageValidationError);
    await expect(store.suppress(ctx, 'nope', snooze())).rejects.toBeInstanceOf(FindingNotFoundError);
    await expect(store.assign(ctx, f.id, { teamId: '' }, 'user-1', AT)).rejects.toBeInstanceOf(TriageValidationError);
  });
});

describe('PgTriageStore: decisions follow the package version', () => {
  it('a recreated finding (same version, new team => new id) on the same advisory/package/target is still suppressed', async () => {
    const old = await seed(make('lodash', 'AFFECTED', { version: '1.0.0' }));
    await store.suppress(ctx, old.id, risk());
    await store.assign(ctx, old.id, { teamId: 'platform' }, 'user-1', AT);
    const recreated = await seed(make('lodash', 'NEW', { version: '1.0.0', team: 'platform' }));
    expect(recreated.id).not.toBe(old.id);
    expect(triageKey(recreated)).toEqual(triageKey(old));
    expect((await store.suppressions(ctx, [recreated.id], AT)).get(recreated.id)?.kind).toBe('accepted-risk');
    expect((await store.assignmentsFor(ctx, [recreated])).get(recreated.id)?.assignee).toEqual({ teamId: 'platform' });
    expect((await store.history(ctx, recreated.id, AT)).map((e) => e.type)).toEqual(['suppressed', 'assigned']);
  });

  it('a decision on 1.0.0 does not hide the advisory on 1.0.1 (the assignment still applies)', async () => {
    const old = await seed(make('lodash', 'AFFECTED', { version: '1.0.0' }));
    await store.suppress(ctx, old.id, notAffected());
    await store.assign(ctx, old.id, { teamId: 'platform' }, 'user-1', AT);
    const bumped = await seed(make('lodash', 'NEW', { version: '1.0.1' }));
    expect(triageKey(bumped)).not.toEqual(triageKey(old));
    expect((await store.suppressions(ctx, [bumped.id, old.id], AT)).has(bumped.id)).toBe(false);
    expect(await store.reconcile(ctx, [bumped], LATER)).toEqual([]);
    expect((await store.history(ctx, bumped.id, AT)).map((e) => e.type)).toEqual(['assigned']);
    expect((await store.assignmentsFor(ctx, [bumped])).get(bumped.id)?.assignee).toEqual({ teamId: 'platform' });
    // A decision on the new version is independent of the old one.
    await store.suppress(ctx, bumped.id, snooze());
    expect((await store.suppressions(ctx, [bumped.id, old.id], AT)).get(old.id)?.kind).toBe('not-affected');
    expect((await store.suppressions(ctx, [bumped.id, old.id], AT)).get(bumped.id)?.kind).toBe('snooze');
  });

  it('covers every manifest of the repo holding that version; the same decision on each file writes one row', async () => {
    const a = await seed(make('yaml', 'AFFECTED', { version: '2.9.1', manifest: 'package.json' }));
    const b = await seed(make('yaml', 'AFFECTED', { version: '2.9.1', manifest: 'web/package-lock.json' }));
    expect(a.id).not.toBe(b.id);
    await store.suppress(ctx, a.id, notAffected());
    expect((await store.suppressions(ctx, [a.id, b.id], AT)).size).toBe(2);
    // The Findings list acts on every finding of a row: re-applying the same decision only moves the state.
    await store.suppress(ctx, b.id, { ...notAffected(), at: '2026-11-29T10:00:01.000Z' });
    expect((await findings.get(ctx, b.id))?.state).toBe('NOT_AFFECTED');
    const { rows } = await db.withTenant(T, (sql) => sql.query<{ package_version: string }>(`SELECT package_version FROM finding_suppressions`));
    expect(rows).toEqual([{ package_version: '2.9.1' }]);
    expect((await store.history(ctx, b.id, AT)).map((e) => e.type)).toEqual(['suppressed']);
    // Undo on the row: the first finding ends the decision, the second (already ended) re-opens too.
    await store.unsuppress(ctx, a.id, 'user-1', LATER);
    await store.unsuppress(ctx, b.id, 'user-1', LATER);
    expect((await findings.get(ctx, a.id))?.state).toBe('NEW');
    expect((await findings.get(ctx, b.id))?.state).toBe('NEW');
  });

  it('platform_core_1010 fills the version of existing rows from plaintext finding bodies', async () => {
    const f = await seed(make('lodash', 'AFFECTED', { version: '1.0.0' }));
    await store.suppress(ctx, f.id, snooze());
    await db.withTenant(T, (sql) => sql.query(`UPDATE finding_suppressions SET package_version = NULL`));
    // The migration is idempotent: re-running it backfills the row as it would on an upgraded database.
    const migration = readFileSync(new URL('../../migrations/platform_core_1010_triage_version.sql', import.meta.url), 'utf8');
    await db.admin(async (sql) => { for (const stmt of splitSql(migration)) await sql.query(stmt); });
    const { rows } = await db.withTenant(T, (sql) => sql.query<{ package_version: string | null }>(`SELECT package_version FROM finding_suppressions`));
    expect(rows).toEqual([{ package_version: '1.0.0' }]);
  });

  it('rows written before the version column are resolved from the finding they were made on', async () => {
    const f = await seed(make('lodash', 'AFFECTED', { version: '1.0.0' }));
    const bumped = await seed(make('lodash', 'NEW', { version: '2.0.0' }));
    await store.suppress(ctx, f.id, snooze());
    // Simulate pre-1010 rows: one whose finding exists, one whose finding was pruned.
    await db.withTenant(T, (sql) => sql.query(`UPDATE finding_suppressions SET package_version = NULL`));
    await db.withTenant(T, (sql) => sql.query(
      `INSERT INTO finding_suppressions (tenant_id, id, finding_id, advisory_id, package_key, target_id, kind, until, reason, created_by, created_at, ended_at, ended_by, ended_reason)
       VALUES ($1, 'gone', 'finding:pruned', $2, 'npm:lodash', 'tgt-payments', 'snooze', $3, 'old', 'user-1', $4, $4, 'user-1', 'unsuppressed')`,
      [T, f.advisoryId, LATER, AT]));
    const fresh = new PgTriageStore(db, findings);
    expect((await fresh.suppressions(ctx, [f.id, bumped.id], AT)).get(f.id)?.kind).toBe('snooze');
    expect((await fresh.suppressions(ctx, [f.id, bumped.id], AT)).has(bumped.id)).toBe(false);
    const { rows } = await db.withTenant(T, (sql) => sql.query<{ id: string; package_version: string }>(`SELECT id, package_version FROM finding_suppressions ORDER BY seq`));
    expect(rows.map((r) => r.package_version)).toEqual(['1.0.0', '']);
    expect(await fresh.resolveLegacyVersions(ctx)).toBe(0);
  });

  it('a different target or package is not covered', async () => {
    const f = await seed(make('lodash'));
    await store.suppress(ctx, f.id, snooze());
    const other = make('underscore');
    const otherTarget: Finding = { ...f, id: 'other-target', asset: { ...f.asset, location: { ...f.asset.location, targetId: 'tgt-web' } } };
    await seed(other);
    await seed(otherTarget);
    expect((await store.suppressions(ctx, [other.id, otherTarget.id, f.id], AT)).size).toBe(1);
  });

  it('reconcile() moves a recreated finding back to NOT_AFFECTED with the recorded justification', async () => {
    const old = await seed(make('lodash', 'AFFECTED', { version: '1.0.0' }));
    await store.suppress(ctx, old.id, notAffected());
    const recreated = await seed(make('lodash', 'NEW', { version: '1.0.0', team: 'platform' }));
    expect(await store.reconcile(ctx, [recreated, old], LATER)).toEqual([recreated.id]);
    const after = await findings.get(ctx, recreated.id);
    expect(after?.state).toBe('NOT_AFFECTED');
    expect(after?.verdict?.justification).toBe('vulnerable_code_not_in_execute_path');
    expect(await store.reconcile(ctx, [after!], LATER)).toEqual([]);
  });
});

describe('PgTriageStore: assignment and history', () => {
  it('records assignments; the latest wins and an empty assignee clears it', async () => {
    const f = await seed(make('a'));
    await store.assign(ctx, f.id, { teamId: 'payments' }, 'user-1', AT);
    await store.assign(ctx, f.id, { teamId: 'payments', userId: 'user-9' }, 'user-1', '2026-11-29T11:00:00.000Z');
    expect((await store.assignmentsFor(ctx, [f])).get(f.id)).toEqual({ assignee: { teamId: 'payments', userId: 'user-9' }, by: 'user-1', at: '2026-11-29T11:00:00.000Z' });
    await store.assign(ctx, f.id, {}, 'user-1', '2026-11-29T12:00:00.000Z');
    expect((await store.assignmentsFor(ctx, [f])).has(f.id)).toBe(false);
  });

  it('the later of two assignments in the same millisecond wins (insertion order, not random ids)', async () => {
    const f = await seed(make('a'));
    for (let i = 0; i < 5; i++) {
      await store.assign(ctx, f.id, { userId: `user-${i}` }, 'user-1', AT);
      expect((await store.assignmentsFor(ctx, [f])).get(f.id)?.assignee).toEqual({ userId: `user-${i}` });
    }
    await store.assign(ctx, f.id, {}, 'user-1', AT);
    expect((await store.assignmentsFor(ctx, [f])).has(f.id)).toBe(false);
    expect((await store.history(ctx, f.id, AT)).map((e) => (e.type === 'assigned' ? e.assignee.userId ?? '-' : e.type))).toEqual(['user-0', 'user-1', 'user-2', 'user-3', 'user-4', '-']);
  });

  it('history lists decisions, expiry and un-suppression in order', async () => {
    const f = await seed(make('a'));
    await store.suppress(ctx, f.id, snooze('2026-11-30T00:00:00.000Z'));
    await store.suppress(ctx, f.id, { ...risk(), at: '2026-12-01T00:00:00.000Z' });
    await store.unsuppress(ctx, f.id, 'user-2', '2026-12-02T00:00:00.000Z');
    await store.assign(ctx, f.id, { userId: 'user-3' }, 'user-2', '2026-12-03T00:00:00.000Z');
    const h = await store.history(ctx, f.id, MUCH_LATER);
    expect(h.map((e) => [e.type, e.at])).toEqual([
      ['suppressed', AT],
      ['expired', '2026-11-30T00:00:00.000Z'],
      ['suppressed', '2026-12-01T00:00:00.000Z'],
      ['unsuppressed', '2026-12-02T00:00:00.000Z'],
      ['assigned', '2026-12-03T00:00:00.000Z'],
    ]);
    expect(h[3]).toMatchObject({ by: 'user-2', kind: 'accepted-risk' });
  });

  it('never logs the free-text reason', async () => {
    const f = await seed(make('a'));
    await store.suppress(ctx, f.id, notAffected());
    expect(JSON.stringify((ctx.logger as unknown as { lines: unknown[] }).lines)).not.toContain('template()');
  });
});

describe('PgTriageStore: tenancy', () => {
  it('RLS: another tenant sees nothing', async () => {
    const f = await seed(make('a'));
    await store.suppress(ctx, f.id, snooze());
    const other = tenantContext('t-other');
    const g = make('a', 'AFFECTED', { tenantId: 't-other' });
    await seed(g, other);
    expect((await store.suppressions(other, [g.id], AT)).size).toBe(0);
    const { rows } = await db.withTenant('t-other', (sql) => sql.query(`SELECT * FROM finding_suppressions`));
    expect(rows).toEqual([]);
  });
});

describe('applySuppressions (read helper)', () => {
  it('flags, excludes or selects suppressed findings; expired snoozes reappear', async () => {
    const a = await seed(make('a'));
    const b = await seed(make('b'));
    const c = await seed(make('c'));
    await store.suppress(ctx, a.id, snooze());
    await store.suppress(ctx, b.id, risk(MUCH_LATER));
    const flagged = await applySuppressions(store, ctx, [a, b, c], AT);
    expect(flagged.map((f) => [f.id, f.suppression?.kind ?? null])).toEqual([[a.id, 'snooze'], [b.id, 'accepted-risk'], [c.id, null]]);
    expect((await applySuppressions(store, ctx, [a, b, c], AT, 'exclude')).map((f) => f.id)).toEqual([c.id]);
    expect((await applySuppressions(store, ctx, [a, b, c], AT, 'only')).map((f) => f.id)).toEqual([a.id, b.id]);
    // after the snooze expires, `a` is actionable again
    expect((await actionableFindings(store, ctx, [a, b, c], LATER)).map((f) => f.id)).toEqual([a.id, c.id]);
  });

  it('works with the contract fake (no suppressionsFor fast path)', async () => {
    const fake = new FakeTriageStore();
    const a = make('a');
    await fake.suppress(ctx, a.id, snooze());
    expect((await applySuppressions(fake, ctx, [a, make('b')], AT, 'exclude')).map((f) => f.id)).toEqual([make('b').id]);
    expect(await applySuppressions(fake, ctx, [], AT)).toEqual([]);
  });
});
