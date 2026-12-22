import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { FactoryRegistry } from '@cvecatcher/contracts';
import type { InventorySource, InventorySourceKey, Sbom, Target, TenantContext } from '@cvecatcher/contracts';
import {
  FakeDependencyTrackClient, InMemoryInventoryDeltaRepository, InMemorySbomRepository, InMemoryTargetRepository, InMemoryTenantRepository,
  RecordingLogger, T, sampleAsset, sampleSbom, sampleTarget, sampleTenant, tenantContext,
} from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { createInventoryActivities, type InventoryDeltaStore } from '../src/activities.js';
import { inventoryDeltaId } from '../src/delta.js';
import { PgInventoryDeltaRepository } from '../src/delta-store.js';
import { INVENTORY_MIGRATIONS_DIR, PgSbomRepository, PgTargetRepository } from '../src/store.js';

const lodashOld = sampleAsset('lodash', '4.17.20');
const lodashNew = sampleAsset('lodash', '4.17.21');
const express = sampleAsset('express', '4.18.2');

/**
 * Scripted source over contracts v0.6: each call yields the next component list, or 'reuse' = the dependency
 * fingerprint matched, so `previous` comes back unchanged. Records the `previous` it was given.
 */
class FingerprintSource implements InventorySource {
  readonly key = 'cdxgen-repo' as const;
  readonly previousSeen: (string | null)[] = [];
  private calls = 0;
  constructor(private readonly script: (Sbom['components'] | 'reuse')[]) {}
  supports(t: Target) { return t.kind === 'repo'; }
  async generateSbom(ctx: TenantContext, t: Target, opts?: { previous?: Sbom | null }): Promise<Sbom> {
    const step = this.script[this.calls++]!;
    this.previousSeen.push(opts?.previous?.id ?? null);
    if (step === 'reuse') return opts!.previous!;
    return sampleSbom(step, { id: `sbom-${this.calls}`, tenantId: ctx.tenantId, targetId: t.id, generatedAt: `2026-11-2${this.calls}T00:00:00.000Z`, sourceRevision: `rev${this.calls}` });
  }
}

async function world(source: InventorySource, stores: { sboms?: InMemorySbomRepository | PgSbomRepository; targets?: InMemoryTargetRepository | PgTargetRepository; deltas?: InventoryDeltaStore } = {}) {
  const tenants = new InMemoryTenantRepository();
  await tenants.upsert(sampleTenant({ retention: { findingsDays: 730, sbomVersionsKept: 2, appLogsDays: 30, auditLogDays: 365 } }));
  const targets = stores.targets ?? new InMemoryTargetRepository();
  await targets.upsert(tenantContext(T), sampleTarget());
  const sboms = stores.sboms ?? new InMemorySbomRepository();
  const deltas = stores.deltas ?? new InMemoryInventoryDeltaRepository();
  const logger = new RecordingLogger();
  const acts = createInventoryActivities({
    tenants, targets, sboms, deltas, logger, dependencyTrack: new FakeDependencyTrackClient(),
    sources: new FactoryRegistry<InventorySourceKey, InventorySource>('inventory').register(source),
  });
  return { acts, deltas, sboms, logger };
}

describe('generateAndStoreSbom with deltas (fakes)', () => {
  it('passes the latest SBOM as previous, stores a delta per change and returns its id', async () => {
    const src = new FingerprintSource([[lodashOld, express], [lodashNew, express]]);
    const { acts, deltas } = await world(src);

    const first = await acts.generateAndStoreSbom(T, 'tgt-payments');
    expect(first).toEqual({ sbomId: 'sbom-1', changed: true, deltaId: inventoryDeltaId('tgt-payments', null, 'sbom-1') });
    expect((await deltas.get(tenantContext(T), first.deltaId!))?.added).toEqual([express, lodashOld]);

    const second = await acts.generateAndStoreSbom(T, 'tgt-payments');
    expect(second).toEqual({ sbomId: 'sbom-2', changed: true, deltaId: inventoryDeltaId('tgt-payments', 'sbom-1', 'sbom-2') });
    const d = (await deltas.get(tenantContext(T), second.deltaId!))!;
    expect(d).toMatchObject({ added: [], removed: [], changed: [{ before: lodashOld, after: lodashNew }], fromRevision: 'rev1', toRevision: 'rev2' });
    expect(src.previousSeen).toEqual([null, 'sbom-1']);
  });

  it('a source that returns the previous SBOM (same fingerprint) is no change: no delta, no new SBOM', async () => {
    const src = new FingerprintSource([[lodashOld], 'reuse']);
    const { acts, deltas, logger } = await world(src);
    await acts.generateAndStoreSbom(T, 'tgt-payments');
    expect(await acts.generateAndStoreSbom(T, 'tgt-payments')).toEqual({ sbomId: 'sbom-1', changed: false });
    expect(await deltas.listForTarget(tenantContext(T), 'tgt-payments')).toHaveLength(1);
    expect(logger.lines.some((l) => l.msg === 'sbom unchanged' && l.fields.reused === true)).toBe(true);
  });

  it('a rebuilt SBOM with the same component set is no change either', async () => {
    const { acts, deltas } = await world(new FingerprintSource([[lodashOld, express], [express, lodashOld]]));
    await acts.generateAndStoreSbom(T, 'tgt-payments');
    expect(await acts.generateAndStoreSbom(T, 'tgt-payments')).toEqual({ sbomId: 'sbom-1', changed: false });
    expect(await deltas.listForTarget(tenantContext(T), 'tgt-payments')).toHaveLength(1);
  });
});

describe('generateAndStoreSbom with deltas (PGlite)', () => {
  let db: Db;
  beforeAll(async () => {
    db = await createPgliteDb();
    await migrate(db, [INVENTORY_MIGRATIONS_DIR]);
  });
  afterAll(async () => { await db.close(); });

  it('no change -> no delta; a version bump -> exactly one changed entry; retention follows the SBOM retention', async () => {
    const deltas = new PgInventoryDeltaRepository(db);
    const src = new FingerprintSource([[lodashOld, express], 'reuse', [lodashNew, express], [lodashOld, express]]);
    const { acts } = await world(src, { sboms: new PgSbomRepository(db), targets: new PgTargetRepository(db), deltas });
    const ctx = tenantContext(T);

    await acts.generateAndStoreSbom(T, 'tgt-payments');
    expect(await acts.generateAndStoreSbom(T, 'tgt-payments')).toEqual({ sbomId: 'sbom-1', changed: false });
    expect(await deltas.listForTarget(ctx, 'tgt-payments')).toHaveLength(1);

    const bump = await acts.generateAndStoreSbom(T, 'tgt-payments');
    expect(bump.changed).toBe(true);
    const d = (await deltas.get(ctx, bump.deltaId!))!;
    expect(d.added).toEqual([]);
    expect(d.removed).toEqual([]);
    expect(d.changed).toEqual([{ before: lodashOld, after: lodashNew }]);

    // sbomVersionsKept = 2: a third version prunes both the oldest SBOM and the oldest delta.
    const back = await acts.generateAndStoreSbom(T, 'tgt-payments');
    expect((await deltas.listForTarget(ctx, 'tgt-payments')).map((x) => x.id)).toEqual([back.deltaId, bump.deltaId]);
    expect(src.previousSeen).toEqual([null, 'sbom-1', 'sbom-1', 'sbom-3']);
  });
});
