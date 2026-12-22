/**
 * Scan progress and per-repository settings (in memory and Pg), the inventory activity's progress rows,
 * heartbeats, fixture setting and package limit, stage budgets and plain failure reasons.
 */
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { FactoryRegistry, type InventorySource, type InventorySourceKey } from '@cvecatcher/contracts';
import {
  FakeDependencyTrackClient, InMemorySbomRepository, InMemoryTargetRepository, InMemoryTenantRepository, RecordingLogger, T,
  fixedClock, sampleTarget, sampleTenant, tenantContext,
} from '@cvecatcher/contracts/fakes';
import { ScriptedCommandRunner, createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { createInventoryActivities } from '../src/activities.js';
import { CdxgenRepoSource } from '../src/sources.js';
import { INVENTORY_MIGRATIONS_DIR } from '../src/store.js';
import {
  InMemoryRepoScanSettingsStore, InMemoryScanProgressStore, PgRepoScanSettingsStore, PgScanProgressStore, SCAN_STATE_DDL,
  createProgressReporter, createScanProgressActivities, normalizeProgress, type InventoryProgressEvent, type ScanProgressStore,
} from '../src/scan-state.js';
import {
  MAX_PACKAGES_PER_SCAN, ScanStageTimeoutError, ScanTooLargeError, assertPackageLimit, scanBudget, scanFailureReason, withStageBudget,
} from '../src/scan-limits.js';
import { fixtureSkipGap } from '../src/test-fixtures.js';
import { FilesGitHub, LOCK_SOURCE, cleanupTempDirs, lock } from './scan-helpers.js';

afterAll(cleanupTempDirs);
const clock = fixedClock('2026-12-02T10:00:00.000Z');
const ctx = tenantContext(T);
const TARGET = sampleTarget();

describe('scan limits', () => {
  it('budgets scale with repository size and are capped', () => {
    expect(scanBudget()).toEqual({ fetchMs: 600_000, inventoryMs: 120_000, matchMs: 300_000 });
    const big = scanBudget({ dependencyFiles: 900, packages: 45_000 });
    expect(big.inventoryMs).toBe(120_000 + 900 * 250);
    expect(big.matchMs).toBe(300_000 + 45_000 * 20);
    expect(scanBudget({ dependencyFiles: 1e6, packages: 1e7 })).toEqual({ fetchMs: 600_000, inventoryMs: 1_800_000, matchMs: 2_700_000 });
    expect(scanBudget({ dependencyFiles: 10 }, 10).fetchMs).toBe(6_000_000);
  });

  it('plain reasons for the user', () => {
    expect(new ScanTooLargeError(45_000, 30_000).message).toBe('This repository is too large for one scan: 45,000 packages; the limit is 30,000.');
    expect(new ScanStageTimeoutError('fetch', 600_000).message).toBe('Fetching the files took too long (more than 10 minutes).');
    expect(new ScanStageTimeoutError('inventory', 345_000).message).toBe('Reading the dependency files took too long (more than 6 minutes).');
    expect(() => assertPackageLimit(MAX_PACKAGES_PER_SCAN)).not.toThrow();
    expect(() => assertPackageLimit(MAX_PACKAGES_PER_SCAN + 1)).toThrow(ScanTooLargeError);
    expect(scanFailureReason(new ScanTooLargeError(9, 8))).toBe('This repository is too large for one scan: 9 packages; the limit is 8.');
    // As Temporal hands them to the workflow: ActivityFailure with an ApplicationFailure or TimeoutFailure cause.
    expect(scanFailureReason({ name: 'ActivityFailure', message: 'Activity task failed', cause: { name: 'ApplicationFailure', type: 'ScanStageTimeoutError', message: 'Fetching the files took too long (more than 10 minutes).' } }))
      .toBe('Fetching the files took too long (more than 10 minutes).');
    expect(scanFailureReason({ name: 'ActivityFailure', message: 'x', cause: { name: 'TimeoutFailure', message: 'activity Heartbeat timeout' } })).toMatch(/stopped responding \(it may have run out of memory\)/);
    // Never a raw message (could hold paths or tokens).
    expect(scanFailureReason(new Error('ENOENT /tmp/checkout/secret'))).toBe('The scan stopped before it finished. The next scheduled scan tries again.');
  });

  it('withStageBudget passes results through and rejects late work', async () => {
    expect(await withStageBudget('inventory', 1000, Promise.resolve(7))).toBe(7);
    let late = 0;
    const slow = new Promise<number>((r) => setTimeout(() => r(5), 50));
    await expect(withStageBudget('inventory', 5, slow, (v) => { late = v; })).rejects.toBeInstanceOf(ScanStageTimeoutError);
    await slow;
    await new Promise((r) => setTimeout(r, 5));
    expect(late).toBe(5);
  });
});

describe('progress reporter', () => {
  it('stores phase changes at once, throttles "reading", always stores the last file, heartbeats every event', async () => {
    const store = new InMemoryScanProgressStore();
    let now = 0;
    const tick = { now: () => new Date(Date.UTC(2026, 11, 2) + now) };
    const beats: InventoryProgressEvent[] = [];
    const writes: string[] = [];
    const spy: ScanProgressStore = { put: async (c, r) => { writes.push(`${r.stage}:${r.done ?? ''}/${r.total ?? ''}`); await store.put(c, r); }, list: (c, ids) => store.list(c, ids) };
    const rep = createProgressReporter({ store: spy, ctx, targetId: 'tgt', clock: tick, heartbeat: (d) => beats.push(d), minIntervalMs: 1000 });
    rep.listener({ phase: 'fetching' });
    for (let i = 0; i <= 900; i++) { now += 10; rep.listener({ phase: 'reading', done: i, total: 900, skippedFixtures: 880 }); }
    rep.listener({ phase: 'inventoried', packages: 12_000, skippedFixtures: 880 });
    await rep.flush();
    expect(beats).toHaveLength(903);
    expect(writes[0]).toBe('fetching:/');
    expect(writes).toContain('reading:900/900');
    expect(writes.length).toBeLessThan(15);
    expect(await store.list(ctx, ['tgt'])).toEqual([{ targetId: 'tgt', stage: 'matching', packages: 12_000, skippedFixtures: 880, updatedAt: tick.now().toISOString() }]);
  });

  it('a store that fails never fails the scan', async () => {
    const logger = new RecordingLogger();
    const rep = createProgressReporter({ store: { put: async () => { throw new Error('db down'); }, list: async () => [] }, ctx: { ...ctx, logger }, targetId: 'tgt', clock });
    rep.listener({ phase: 'fetching' });
    await rep.flush();
    expect(logger.lines.some((l) => l.msg === 'scan progress not stored')).toBe(true);
  });

  it('normalizeProgress keeps only what belongs to the stage', () => {
    expect(normalizeProgress({ targetId: 't', stage: 'reading', done: 12, total: 9, packages: 5, updatedAt: 'x' })).toEqual({ targetId: 't', stage: 'reading', done: 9, total: 9, updatedAt: 'x' });
    expect(normalizeProgress({ targetId: 't', stage: 'failed', updatedAt: 'x' }).reason).toBe('The scan stopped before it finished.');
    expect(normalizeProgress({ targetId: 't', stage: 'failed', reason: 'r'.repeat(1000), updatedAt: 'x' }).reason).toHaveLength(300);
  });
});

async function world(o: { progress?: ScanProgressStore; settings?: InMemoryRepoScanSettingsStore; maxPackages?: number; files?: Record<string, string>; beats?: unknown[] } = {}) {
  const tenants = new InMemoryTenantRepository();
  await tenants.upsert(sampleTenant());
  const targets = new InMemoryTargetRepository();
  await targets.upsert(ctx, TARGET);
  const sboms = new InMemorySbomRepository();
  const github = new FilesGitHub(o.files ?? { 'requirements.txt': lock('app', 4), 'test/golden/x/requirements.txt': lock('g', 100) });
  const source = new CdxgenRepoSource({
    runner: new ScriptedCommandRunner({}), github, clock, cdxgen: false, vendored: false, gapReaders: { actions: false, images: false, vendoredJs: false },
    manifestSources: [LOCK_SOURCE], budgetScale: 1,
  });
  const registry = new FactoryRegistry<InventorySourceKey, InventorySource>('inventory').register(source);
  const acts = createInventoryActivities({
    tenants, targets, sboms, sources: registry, dependencyTrack: new FakeDependencyTrackClient(), logger: new RecordingLogger(), clock,
    ...(o.progress ? { progress: o.progress } : {}), ...(o.settings ? { settings: o.settings } : {}),
    ...(o.maxPackages !== undefined ? { maxPackages: o.maxPackages } : {}),
    ...(o.beats ? { heartbeat: (d: unknown) => { o.beats!.push(d); }, heartbeatIntervalMs: 5 } : {}),
  });
  return { acts, sboms, github };
}

describe('generateAndStoreSbom', () => {
  it('records fetching -> reading -> matching with counts and the skipped fixtures; heartbeats; unchanged rescan is done', async () => {
    const progress = new InMemoryScanProgressStore();
    const beats: unknown[] = [];
    const w = await world({ progress, beats });
    const r = await w.acts.generateAndStoreSbom(T, TARGET.id);
    expect(r.changed).toBe(true);
    expect(await progress.list(ctx, [TARGET.id])).toEqual([{ targetId: TARGET.id, stage: 'matching', packages: 4, skippedFixtures: 1, updatedAt: '2026-12-02T10:00:00.000Z' }]);
    expect(beats).toContainEqual({ phase: 'fetching' });
    expect(beats).toContainEqual({ phase: 'reading', done: 1, total: 1, skippedFixtures: 1 });
    const sbom = await w.sboms.latest(ctx, TARGET.id);
    expect(sbom?.coverageGaps).toContain(fixtureSkipGap(1));
    // Same inputs again: nothing for detect to match, so the scan is finished here.
    const again = await w.acts.generateAndStoreSbom(T, TARGET.id);
    expect(again.changed).toBe(false);
    expect((await progress.list(ctx, [TARGET.id]))[0]).toMatchObject({ stage: 'done', packages: 4 });
  });

  it('the repository setting includeTestFixtures scans the fixtures', async () => {
    const settings = new InMemoryRepoScanSettingsStore();
    await settings.set(ctx, TARGET.id, { includeTestFixtures: true });
    const w = await world({ settings });
    await w.acts.generateAndStoreSbom(T, TARGET.id);
    expect(w.github.accepted).toEqual(['requirements.txt', 'test/golden/x/requirements.txt']);
    expect((await w.sboms.latest(ctx, TARGET.id))?.components).toHaveLength(104);
  });

  it('over the package limit: fails with the plain reason, stores nothing, says so in progress', async () => {
    const progress = new InMemoryScanProgressStore();
    const settings = new InMemoryRepoScanSettingsStore();
    await settings.set(ctx, TARGET.id, { includeTestFixtures: true });
    const w = await world({ progress, settings, maxPackages: 100 });
    const err = await w.acts.generateAndStoreSbom(T, TARGET.id).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ScanTooLargeError);
    expect((err as Error).message).toBe('This repository is too large for one scan: 104 packages; the limit is 100.');
    expect(await w.sboms.latest(ctx, TARGET.id)).toBeNull();
    expect(await progress.list(ctx, [TARGET.id])).toEqual([{ targetId: TARGET.id, stage: 'failed', reason: (err as Error).message, skippedFixtures: 0, updatedAt: '2026-12-02T10:00:00.000Z' }]);
    // The fixture exclusion is what keeps the same repository under the limit.
    const ok = await world({ maxPackages: 100 });
    await expect(ok.acts.generateAndStoreSbom(T, TARGET.id)).resolves.toMatchObject({ changed: true });
  });

  it('recordScanFailure (workflow side) stores the final reason', async () => {
    const progress = new InMemoryScanProgressStore();
    const acts = createScanProgressActivities({ progress, clock, context: async (tenantId) => tenantContext(tenantId) });
    await acts.recordScanFailure(T, 'tgt-x', 'Fetching the files took too long (more than 10 minutes).');
    expect(await progress.list(ctx, ['tgt-x'])).toEqual([{ targetId: 'tgt-x', stage: 'failed', reason: 'Fetching the files took too long (more than 10 minutes).', updatedAt: '2026-12-02T10:00:00.000Z' }]);
  });
});

describe('Pg stores (SCAN_STATE_DDL)', () => {
  let db: Db;
  beforeAll(async () => {
    db = await createPgliteDb();
    expect(await migrate(db, [INVENTORY_MIGRATIONS_DIR])).toContain('inventory_1000_scan_state.sql');
  });
  afterAll(async () => { await db.close(); });

  it('the migration file is exactly SCAN_STATE_DDL', async () => {
    expect(await readFile(join(INVENTORY_MIGRATIONS_DIR, 'inventory_1000_scan_state.sql'), 'utf8')).toBe(SCAN_STATE_DDL);
  });

  it('progress: upsert per target, list sorted, tenant-isolated', async () => {
    const store = new PgScanProgressStore(db);
    await store.put(ctx, { targetId: 'b', stage: 'reading', done: 312, total: 901, skippedFixtures: 880, updatedAt: '2026-12-02T10:00:00.000Z' });
    await store.put(ctx, { targetId: 'a', stage: 'fetching', updatedAt: '2026-12-02T10:00:00.000Z' });
    await store.put(ctx, { targetId: 'a', stage: 'matching', packages: 12_000, updatedAt: '2026-12-02T10:01:00.000Z' });
    expect(await store.list(ctx, ['b', 'a', 'missing'])).toEqual([
      { targetId: 'a', stage: 'matching', packages: 12_000, updatedAt: '2026-12-02T10:01:00.000Z' },
      { targetId: 'b', stage: 'reading', done: 312, total: 901, skippedFixtures: 880, updatedAt: '2026-12-02T10:00:00.000Z' },
    ]);
    expect(await store.list(tenantContext('t-other'), ['a', 'b'])).toEqual([]);
    expect(await store.list(ctx, [])).toEqual([]);
  });

  it('the skipped-fixture count survives queued / done updates and is replaced by the next inventory (0 too)', async () => {
    for (const store of [new PgScanProgressStore(db), new InMemoryScanProgressStore()]) {
      await store.put(ctx, { targetId: 'k', stage: 'matching', packages: 10, skippedFixtures: 880, updatedAt: '2026-12-02T10:00:00.000Z' });
      await store.put(ctx, { targetId: 'k', stage: 'done', packages: 10, updatedAt: '2026-12-02T10:01:00.000Z' });
      await store.put(ctx, { targetId: 'k', stage: 'queued', updatedAt: '2026-12-02T11:00:00.000Z' });
      expect((await store.list(ctx, ['k']))[0]).toEqual({ targetId: 'k', stage: 'queued', skippedFixtures: 880, updatedAt: '2026-12-02T11:00:00.000Z' });
      await store.put(ctx, { targetId: 'k', stage: 'reading', done: 0, total: 3, skippedFixtures: 0, updatedAt: '2026-12-02T11:01:00.000Z' });
      expect((await store.list(ctx, ['k']))[0]?.skippedFixtures).toBe(0);
    }
  });

  it('settings: default off, set and read back, tenant-isolated', async () => {
    const store = new PgRepoScanSettingsStore(db, clock);
    expect(await store.get(ctx, 'a')).toEqual({ includeTestFixtures: false });
    await store.set(ctx, 'a', { includeTestFixtures: true });
    expect(await store.get(ctx, 'a')).toEqual({ includeTestFixtures: true });
    expect(await store.get(tenantContext('t-other'), 'a')).toEqual({ includeTestFixtures: false });
    await store.set(ctx, 'a', { includeTestFixtures: false });
    expect(await store.get(ctx, 'a')).toEqual({ includeTestFixtures: false });
  });
});
