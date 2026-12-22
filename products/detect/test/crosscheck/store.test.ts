import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createPgliteDb, type Db } from '@cvecatcher/platform-core';
import { fixedClock, RecordingLogger, tenantContext } from '@cvecatcher/contracts/fakes';
import type { TenantContext } from '@cvecatcher/contracts';
import { migrateDetect } from '../../src/index.js';
import {
  crosscheckWeeklyReport, InMemoryCrosscheckStore, PgCrosscheckStore, runCrosscheck,
  type CrosscheckDeps, type CrosscheckRow, type CrosscheckStore, type DependabotAlertsResultLike,
} from '../../src/crosscheck/index.js';

const T = ['t-alpha', 't-beta', 't-gamma', 't-delta'].map((t) => tenantContext(t));
const [A, B, C, D] = T as [TenantContext, TenantContext, TenantContext, TenantContext];
const DAY = '2026-12-01T10:00:00.000Z';
const row = (pkg: string, verdict: CrosscheckRow['verdict'], over: Partial<CrosscheckRow> = {}): CrosscheckRow => ({
  ecosystem: 'npm', package: pkg, version: '1.0.0', advisoryId: `GHSA-${pkg.toUpperCase()}`, manifestPath: 'svc/package-lock.json', verdict, ...over,
});

const stores: [string, () => Promise<{ store: CrosscheckStore; db?: Db }>][] = [
  ['PgCrosscheckStore', async () => {
    const db = await createPgliteDb();
    expect(await migrateDetect(db)).toContain('detect_0300_crosscheck.sql');
    return { store: new PgCrosscheckStore(db), db };
  }],
  ['InMemoryCrosscheckStore', async () => ({ store: new InMemoryCrosscheckStore() })],
];

describe.each(stores)('%s', (_name, make) => {
  let store: CrosscheckStore;
  let db: Db | undefined;
  beforeEach(async () => ({ store, db } = await make()));
  afterEach(async () => db?.close());

  it('opt-in per workspace; opting out erases the workspace rows', async () => {
    expect(await store.isEnabled(A)).toBe(false);
    await store.setEnabled(A, true, DAY);
    expect(await store.isEnabled(A)).toBe(true);
    expect(await store.isEnabled(B)).toBe(false);
    await store.recordRun(A, { targetId: 'tgt-1', runId: 'r1', recordedAt: DAY, status: 'ok', rows: [row('a', 'both')] });
    expect(await store.latest(A)).toHaveLength(1);
    expect(await store.latest(B)).toEqual([]); // tenant isolation
    await store.setEnabled(A, false, DAY);
    expect(await store.latest(A)).toEqual([]);
    // A run that finishes after the opt-out stores nothing.
    await store.recordRun(A, { targetId: 'tgt-1', runId: 'r2', recordedAt: DAY, status: 'ok', rows: [row('a', 'both')] });
    expect(await store.latest(A)).toEqual([]);
  });

  it('the platform rollups never go below 3 workspaces or a 7-day window, whatever the caller asks', async () => {
    await store.setEnabled(A, true, DAY);
    await store.recordRun(A, { targetId: 'tgt-1', runId: 'r1', recordedAt: DAY, status: 'ok', rows: [row('a', 'only-dependabot')] });
    const week = { since: '2026-11-26T00:00:00.000Z', until: '2026-12-03T00:00:00.000Z' };
    expect(await store.recallByEcosystem({ ...week, minWorkspaces: 1 })).toEqual([]);
    expect(await store.missClusters({ ...week, minWorkspaces: 1, limit: 100 })).toEqual([]);
    expect(await store.recallByEcosystem({ since: '2026-12-01T00:00:00.000Z', until: '2026-12-03T00:00:00.000Z', minWorkspaces: 3 })).toEqual([]);
  });

  it('keeps the latest run per target and replaces a re-recorded run', async () => {
    await store.setEnabled(A, true, DAY);
    await store.recordRun(A, { targetId: 'tgt-1', runId: 'r1', recordedAt: '2026-11-30T00:00:00.000Z', status: 'ok', rows: [row('a', 'both')] });
    await store.recordRun(A, { targetId: 'tgt-1', runId: 'r2', recordedAt: DAY, status: 'ok', rows: [row('a', 'both'), row('b', 'only-dependabot', { version: null })] });
    await store.recordRun(A, { targetId: 'tgt-1', runId: 'r2', recordedAt: DAY, status: 'ok', rows: [row('b', 'only-dependabot', { version: null })] });
    const [run] = await store.latest(A, { targetId: 'tgt-1' });
    expect(run).toMatchObject({ runId: 'r2', status: 'ok', recordedAt: DAY });
    expect(run!.rows).toEqual([row('b', 'only-dependabot', { version: null })]);
  });

  it('weekly aggregate: recall per ecosystem and miss clusters, withheld below 3 workspaces, no identifiers', async () => {
    // Three opted-in workspaces miss "evil" in package-lock.json; one opted-in workspace alone misses "rare".
    for (const [i, ctx] of [A, B, C].entries()) {
      await store.setEnabled(ctx, true, DAY);
      await store.recordRun(ctx, {
        targetId: `secret-target-${i}`, runId: `run-${i}`, recordedAt: DAY, status: 'ok',
        rows: [row('ok', 'both'), row('evil', 'only-dependabot', { manifestPath: `private-${i}/dir/package-lock.json` }), row('ours', 'only-cvecatcher'),
          ...(i === 0 ? [row('rare', 'only-dependabot'), row('pyx', 'both', { ecosystem: 'pypi' })] : [])],
      });
    }
    // Not opted in any more / outside the window / not permitted: excluded.
    await store.setEnabled(D, true, DAY);
    await store.recordRun(D, { targetId: 'x', runId: 'old', recordedAt: '2026-10-01T00:00:00.000Z', status: 'ok', rows: [row('evil', 'only-dependabot')] });
    await store.recordRun(D, { targetId: 'y', runId: 'np', recordedAt: DAY, status: 'not-permitted', rows: [] });

    const rep = await crosscheckWeeklyReport(store, { until: '2026-12-02T00:00:00.000Z', minWorkspaces: 1 });
    expect(rep.minWorkspaces).toBe(3); // never below 3
    expect(rep.recallByEcosystem).toEqual([{ ecosystem: 'npm', workspaces: 3, targets: 3, both: 3, onlyDependabot: 4, onlyCvecatcher: 3, recall: 3 / 7 }]);
    expect(rep.topMissClusters).toEqual([{ ecosystem: 'npm', package: 'evil', advisoryId: 'GHSA-EVIL', basename: 'package-lock.json', workspaces: 3, targets: 3, rows: 3 }]);
    expect(rep.learningItems).toHaveLength(1);
    expect(rep.learningItems[0]!.key).toBe('dependabot-miss:npm:evil:GHSA-EVIL:package-lock.json');

    // Privacy: no tenant id, target id, run id, version or directory leaves in the aggregate.
    const text = JSON.stringify(rep);
    for (const forbidden of ['t-alpha', 't-beta', 't-gamma', 't-delta', 'secret-target', 'run-', 'private-', '1.0.0', 'rare']) expect(text).not.toContain(forbidden);
    const walk = (v: unknown): string[] => (Array.isArray(v) ? v.flatMap(walk) : v && typeof v === 'object' ? Object.entries(v).flatMap(([k, x]) => [k, ...walk(x)]) : []);
    for (const k of walk(rep)) expect(k).not.toMatch(/^(tenantId|tenant_id|tenant|workspaceId|workspace|actor|userId|user|email|repo|repository|text|comment|targetId|runId)$/i);
  });
});

describe('runCrosscheck', () => {
  const deps = (store: CrosscheckStore, result: DependabotAlertsResultLike, calls: string[] = []): CrosscheckDeps => ({
    store,
    clock: fixedClock(DAY),
    alerts: { listOpenAlerts: async (_ctx, repo) => { calls.push(repo); return result; } },
    findings: async () => [{ ecosystem: 'npm', package: 'a', version: '1.0.0', advisoryId: 'CVE-1', aliases: [], manifestPath: 'package-lock.json' }],
    inventory: async () => [{ ecosystem: 'npm', package: 'b', version: '2.0.0', manifestPath: 'package-lock.json' }],
  });
  const ok: DependabotAlertsResultLike = {
    status: 'ok', truncated: false,
    alerts: [
      { number: 1, ecosystem: 'npm', githubEcosystem: 'npm', package: 'a', manifestPath: 'package-lock.json', ghsaId: 'GHSA-A', ids: ['CVE-1', 'GHSA-A'] },
      { number: 2, ecosystem: 'npm', githubEcosystem: 'npm', package: 'b', manifestPath: 'package-lock.json', ghsaId: 'GHSA-B', ids: ['GHSA-B'] },
    ],
  };

  it('does nothing for a workspace that has not opted in (no GitHub call)', async () => {
    const calls: string[] = [];
    const store = new InMemoryCrosscheckStore();
    expect(await runCrosscheck(A, deps(store, ok, calls), { targetId: 't', repo: 'acme/app', runId: 'r' })).toEqual({ status: 'skipped', reason: 'not-opted-in' });
    expect(calls).toEqual([]);
  });

  it('stores rows and returns counts; logs carry no repo or package names', async () => {
    const store = new InMemoryCrosscheckStore();
    await store.setEnabled(A, true, DAY);
    const logger = new RecordingLogger();
    const out = await runCrosscheck({ ...A, logger }, deps(store, ok), { targetId: 't', repo: 'acme/app', runId: 'r' });
    expect(out).toEqual({ status: 'ok', counts: { both: 1, onlyDependabot: 1, onlyCvecatcher: 0 }, unconfirmed: 1 });
    expect((await store.latest(A))[0]!.rows).toEqual([
      { ecosystem: 'npm', package: 'a', version: '1.0.0', advisoryId: 'GHSA-A', manifestPath: 'package-lock.json', verdict: 'both' },
      { ecosystem: 'npm', package: 'b', version: '2.0.0', advisoryId: 'GHSA-B', manifestPath: 'package-lock.json', verdict: 'only-dependabot' },
    ]);
    expect(JSON.stringify(logger.lines)).not.toMatch(/acme|package-lock|"a"|"b"/);
  });

  it('a missing GitHub permission is recorded as not-permitted, not thrown', async () => {
    const store = new InMemoryCrosscheckStore();
    await store.setEnabled(A, true, DAY);
    expect(await runCrosscheck(A, deps(store, { status: 'not-permitted' }), { targetId: 't', repo: 'acme/app', runId: 'r' }))
      .toEqual({ status: 'not-permitted', counts: { both: 0, onlyDependabot: 0, onlyCvecatcher: 0 }, unconfirmed: 0 });
    expect((await store.latest(A))[0]).toMatchObject({ status: 'not-permitted', rows: [] });
  });
});
