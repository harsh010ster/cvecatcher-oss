import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { FactoryRegistry } from '@cvecatcher/contracts';
import type { InventorySource, InventorySourceKey, Sbom, Target, TenantContext } from '@cvecatcher/contracts';
import {
  FakeDependencyTrackClient, InMemorySbomRepository, InMemoryTargetRepository, InMemoryTenantRepository, RecordingLogger, T,
  fixedClock, sampleAsset, sampleSbom, sampleTarget, sampleTenant, tenantContext,
} from '@cvecatcher/contracts/fakes';
import { ScriptedCommandRunner, createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { createInventoryActivities, InventoryNotFoundError } from '../src/activities.js';
import { SyftOciSource, syftArgs } from '../src/sources.js';
import { INVENTORY_MIGRATIONS_DIR, PgSbomRepository, PgTargetRepository } from '../src/store.js';
import { fixtureText } from './helpers.js';

/** Scripted source: returns the next SBOM components for each call, stamped with the clock. */
class ScriptedSource implements InventorySource {
  readonly key = 'cdxgen-repo' as const;
  calls = 0;
  constructor(private readonly versions: Sbom['components'][], private readonly clock = fixedClock('2026-11-20T00:00:00.000Z')) {}
  supports(t: Target) { return t.kind === 'repo'; }
  async generateSbom(ctx: TenantContext, t: Target): Promise<Sbom> {
    const components = this.versions[Math.min(this.calls, this.versions.length - 1)]!;
    this.calls++;
    this.clock.set(`2026-11-2${this.calls}T00:00:00.000Z`);
    return sampleSbom(components, { id: `sbom-${this.calls}`, tenantId: ctx.tenantId, targetId: t.id, generatedAt: this.clock.now().toISOString(), sourceRevision: `rev${this.calls}` });
  }
}

const lodashOld = sampleAsset('lodash', '4.17.20');
const lodashNew = sampleAsset('lodash', '4.17.21');
const express = sampleAsset('express', '4.18.2');

async function fakes(source: InventorySource, retention = 10) {
  const tenants = new InMemoryTenantRepository();
  await tenants.upsert(sampleTenant({ retention: { findingsDays: 730, sbomVersionsKept: retention, appLogsDays: 30, auditLogDays: 365 } }));
  const targets = new InMemoryTargetRepository();
  const ctx = tenantContext(T);
  await targets.upsert(ctx, sampleTarget());
  await targets.upsert(ctx, sampleTarget({ id: 'tgt-a', ref: 'acme/a' }));
  await targets.upsert(ctx, sampleTarget({ id: 'tgt-img', kind: 'image', ref: 'ghcr.io/acme/payments:1.4.2' }));
  const sboms = new InMemorySbomRepository();
  const dt = new FakeDependencyTrackClient();
  const logger = new RecordingLogger();
  const registry = new FactoryRegistry<InventorySourceKey, InventorySource>('inventory').register(source);
  return { tenants, targets, sboms, dt, logger, acts: createInventoryActivities({ tenants, targets, sboms, sources: registry, dependencyTrack: dt, logger }) };
}

describe('createInventoryActivities (fakes)', () => {
  it('listTargets returns all targets or the requested ones, sorted by id', async () => {
    const { acts } = await fakes(new ScriptedSource([[]]));
    expect((await acts.listTargets(T, [])).map((t) => t.id)).toEqual(['tgt-a', 'tgt-img', 'tgt-payments']);
    expect((await acts.listTargets(T, ['tgt-payments', 'missing'])).map((t) => t.id)).toEqual(['tgt-payments']);
  });

  it('generateAndStoreSbom stores new inventories and reports changed=false when the component set hash is unchanged', async () => {
    const src = new ScriptedSource([[lodashOld, express], [express, lodashOld], [lodashNew, express]]);
    const { acts, logger } = await fakes(src);

    expect(await acts.generateAndStoreSbom(T, 'tgt-payments')).toEqual({ sbomId: 'sbom-1', changed: true });
    // Same set in another order (and a new revision): unchanged, the existing SBOM stays latest.
    expect(await acts.generateAndStoreSbom(T, 'tgt-payments')).toEqual({ sbomId: 'sbom-1', changed: false });
    expect((await acts.latestSbom(T, 'tgt-payments'))?.id).toBe('sbom-1');
    expect(await acts.generateAndStoreSbom(T, 'tgt-payments')).toEqual({ sbomId: 'sbom-3', changed: true });
    expect((await acts.latestSbom(T, 'tgt-payments'))?.components.map((c) => c.version).sort()).toEqual(['4.17.21', '4.18.2']);
    expect(src.calls).toBe(3);
    expect(logger.lines.every((l) => l.fields.tenant_id === T)).toBe(true);
  });

  it('applies the tenant retention after storing', async () => {
    const src = new ScriptedSource([[lodashOld], [lodashNew], [express]]);
    const { acts, sboms } = await fakes(src, 2);
    for (let i = 0; i < 3; i++) await acts.generateAndStoreSbom(T, 'tgt-payments');
    expect(await sboms.prune(tenantContext(T), 2)).toBe(0); // already pruned to 2
    expect((await acts.latestSbom(T, 'tgt-payments'))?.id).toBe('sbom-3');
  });

  it('fails clearly for unknown tenants, targets, or targets no source supports', async () => {
    const { acts } = await fakes(new ScriptedSource([[]]));
    await expect(acts.generateAndStoreSbom('t-ghost', 'tgt-payments')).rejects.toThrow(InventoryNotFoundError);
    await expect(acts.generateAndStoreSbom(T, 'missing')).rejects.toThrow(/target missing not found/);
    await expect(acts.generateAndStoreSbom(T, 'tgt-img')).rejects.toThrow(/inventory source for target kind image/);
  });

  it('uploadSbomToDependencyTrack uploads the SBOM with its target', async () => {
    const { acts, dt } = await fakes(new ScriptedSource([[lodashOld]]));
    const { sbomId } = await acts.generateAndStoreSbom(T, 'tgt-payments');
    await acts.uploadSbomToDependencyTrack(T, sbomId);
    expect(dt.uploads).toEqual([{ target: 'tgt-payments', sbomId }]);
    await expect(acts.uploadSbomToDependencyTrack(T, 'sbom-missing')).rejects.toThrow(/sbom sbom-missing not found/);
  });

  it('assetPresent answers from the latest SBOM, and refuses to guess without one', async () => {
    const { acts } = await fakes(new ScriptedSource([[lodashOld, express], [lodashNew, express]]));
    await acts.generateAndStoreSbom(T, 'tgt-payments');
    expect(await acts.assetPresent(T, 'tgt-payments', lodashOld.id)).toEqual({ sbomId: 'sbom-1', present: true });
    await acts.generateAndStoreSbom(T, 'tgt-payments');
    expect(await acts.assetPresent(T, 'tgt-payments', lodashOld.id)).toEqual({ sbomId: 'sbom-2', present: false });
    expect(await acts.assetPresent(T, 'tgt-payments', lodashNew.id)).toEqual({ sbomId: 'sbom-2', present: true });
    await expect(acts.assetPresent(T, 'tgt-a', lodashOld.id)).rejects.toThrow(InventoryNotFoundError);
  });

  it('activity results are JSON-serializable', async () => {
    const { acts } = await fakes(new ScriptedSource([[lodashOld]]));
    await acts.generateAndStoreSbom(T, 'tgt-payments');
    const sbom = await acts.latestSbom(T, 'tgt-payments');
    expect(JSON.parse(JSON.stringify(sbom))).toEqual(sbom);
  });
});

describe('createInventoryActivities (PGlite stores + syft source)', () => {
  let db: Db;
  beforeAll(async () => {
    db = await createPgliteDb();
    await migrate(db, [INVENTORY_MIGRATIONS_DIR]);
  });
  afterAll(async () => { await db.close(); });

  it('runs end to end: syft -> Pg store -> Dependency-Track -> assetPresent', async () => {
    const image = sampleTarget({ id: 'tgt-img', kind: 'image', ref: 'ghcr.io/acme/payments:1.4.2' });
    const runner = new ScriptedCommandRunner({ [['syft', ...syftArgs(image.ref)].join(' ')]: { stdout: fixtureText('syft-alpine-node-image.json') } });
    const clock = fixedClock('2026-11-20T10:00:00.000Z');
    const tenants = new InMemoryTenantRepository();
    await tenants.upsert(sampleTenant());
    const targets = new PgTargetRepository(db);
    await targets.upsert(tenantContext(T), image);
    const dt = new FakeDependencyTrackClient();
    const acts = createInventoryActivities({
      tenants, targets, sboms: new PgSbomRepository(db), sources: [new SyftOciSource({ runner, clock })], dependencyTrack: dt, logger: new RecordingLogger(),
    });

    const first = await acts.generateAndStoreSbom(T, 'tgt-img');
    expect(first.changed).toBe(true);
    clock.set('2026-11-21T10:00:00.000Z');
    expect(await acts.generateAndStoreSbom(T, 'tgt-img')).toEqual({ sbomId: first.sbomId, changed: false });

    await acts.uploadSbomToDependencyTrack(T, first.sbomId);
    expect(dt.uploads).toEqual([{ target: 'tgt-img', sbomId: first.sbomId }]);

    const latest = (await acts.latestSbom(T, 'tgt-img'))!;
    const log4j = latest.components.find((c) => c.name === 'org.apache.logging.log4j:log4j-core')!;
    expect(await acts.assetPresent(T, 'tgt-img', log4j.id)).toEqual({ sbomId: first.sbomId, present: true });
    expect(await acts.listTargets(T, [])).toEqual([image]);
  });
});
