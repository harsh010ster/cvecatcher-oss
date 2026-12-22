/** UploadInventorySource (files via readers only, SBOMs) and UploadIngestService on PGlite. */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { FactoryRegistry, type InventorySource, type InventorySourceKey } from '@cvecatcher/contracts';
import { RecordingLogger, T, fixedClock, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { INVENTORY_MIGRATIONS_DIR, PgSbomRepository, PgTargetRepository } from '../../src/store.js';
import { CdxgenRepoSource } from '../../src/sources.js';
import {
  REFUSING_COMMAND_RUNNER,
  RecordingUploadPipeline,
  TemporalUploadPipeline,
  UploadExecutionRefusedError,
  UploadIngestService,
  UploadInventorySource,
  createReadersOnlyDirectoryInventory,
  detectRequestForUpload,
} from '../../src/upload/index.js';
import { NPM_LOCK_SOURCE, SHA, file, packageLock, uploadFixture } from './helpers.js';

const clock = fixedClock('2026-11-29T10:00:00.000Z');
const target = sampleTarget({ id: 'tgt-upl', ref: 'upload:acme/payments' });
let db: Db;
let sboms: PgSbomRepository;
const ctx = tenantContext(T);

beforeAll(async () => {
  db = await createPgliteDb();
  await migrate(db, [INVENTORY_MIGRATIONS_DIR]);
  sboms = new PgSbomRepository(db);
  await new PgTargetRepository(db).upsert(ctx, target);
  await new PgTargetRepository(db).upsert(tenantContext('t-other'), { ...target, tenantId: 't-other' });
});
afterAll(async () => { await db.close(); });

function source(over: Partial<ConstructorParameters<typeof UploadInventorySource>[0]> = {}) {
  return new UploadInventorySource({ clock, sboms, directory: createReadersOnlyDirectoryInventory({ clock, manifestSources: [NPM_LOCK_SOURCE] }), ...over });
}

describe('UploadInventorySource', () => {
  it('supports upload targets only (ref "upload:..." by default) and registers under key "upload"', () => {
    const s = source();
    expect(s.key).toBe('upload');
    expect(s.supports(target)).toBe(true);
    expect(s.supports(sampleTarget())).toBe(false);
    expect(source({ isUploadTarget: (t) => t.id === 'x' }).supports(sampleTarget({ id: 'x' }))).toBe(true);
    // Registered before cdxgen-repo, the upload target never reaches a repository checkout.
    const registry = new FactoryRegistry<InventorySourceKey, InventorySource>('InventorySource').register(s);
    expect(registry.get('upload')).toBe(s);
  });

  it('dependency files: read by our lockfile readers only, never a command or a repository', async () => {
    const logger = new RecordingLogger();
    const out = await source().fromFiles({ ...ctx, logger }, target, {
      files: [file('services/api/package-lock.json', packageLock({ lodash: '4.17.20', minimist: '1.2.5' }, ['lodash']))],
      sourceRevision: SHA,
    });
    expect(out.format).toBe('files');
    expect(out.fileCount).toBe(1);
    expect(out.sbom.generator).toEqual({ name: 'upload/cvecatcher-readers', version: '1' });
    expect(out.sbom.sourceRevision).toBe(SHA);
    expect(out.sbom.id).toMatch(/^sbom_upl_[0-9a-f]{32}$/);
    expect(out.sbom.dependencyFingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(out.sbom.components.map((c) => [c.purl, c.location.manifestPath, c.location.direct])).toEqual([
      ['pkg:npm/lodash@4.17.20', 'services/api/package-lock.json', true],
      ['pkg:npm/minimist@1.2.5', 'services/api/package-lock.json', false],
    ]);
    // Logs carry counts only: never paths' content or file content.
    expect(logger.lines.length).toBeGreaterThan(0);
    expect(JSON.stringify(logger.lines)).not.toMatch(/4\.17\.20|lodash|minimist/);
  });

  it('the readers-only inventory refuses to execute anything', async () => {
    await expect(REFUSING_COMMAND_RUNNER.run({ bin: 'cdxgen', args: [], cwd: '/', timeoutMs: 1 })).rejects.toBeInstanceOf(UploadExecutionRefusedError);
    const dir = createReadersOnlyDirectoryInventory({ clock });
    expect(dir).toBeInstanceOf(CdxgenRepoSource);
    // cdxgen off: generateSbom (which would need a checkout and git) is refused, fromDirectory is not.
    await expect((dir as CdxgenRepoSource).generateSbom(ctx, target)).rejects.toBeInstanceOf(UploadExecutionRefusedError);
  });

  it('rejects source files and invalid SHAs before reading anything', async () => {
    await expect(source().fromFiles(ctx, target, { files: [file('src/index.js', 'secret()')] })).rejects.toMatchObject({ code: 'not-a-dependency-file' });
    await expect(source().fromFiles(ctx, target, { files: [file('go.mod', 'module x\n')], sourceRevision: 'HEAD' })).rejects.toMatchObject({ code: 'invalid-source-revision' });
  });

  it('without a SHA, the sourceRevision is a content-derived upload id', async () => {
    const a = await source().fromSbom(ctx, target, { content: uploadFixture('cyclonedx-1.4.json') });
    const b = await source().fromSbom(ctx, target, { content: uploadFixture('cyclonedx-1.4.json') });
    expect(a.sbom.sourceRevision).toMatch(/^upload-[0-9a-f]{16}$/);
    expect(a.sbom.id).toBe(b.sbom.id);
  });

  it('scheduled runs: an empty SBOM naming the gap before the first upload, then the last upload unchanged', async () => {
    const s = source({ sboms: { latest: async () => null } });
    const empty = await s.generateSbom(ctx, target);
    expect(empty.components).toEqual([]);
    expect(empty.gaps).toEqual([{ kind: 'not-inventoried', count: 1, detail: 'no SBOM or dependency files have been uploaded for this target yet' }]);
    const prev = { ...empty, id: 'sbom_prev' };
    expect(await s.generateSbom(ctx, target, { previous: prev })).toBe(prev);
  });
});

describe('UploadIngestService (PGlite)', () => {
  const pipeline = new RecordingUploadPipeline();
  let svc: UploadIngestService;
  beforeAll(() => { svc = new UploadIngestService({ source: source(), sboms, pipeline, sbomVersionsKept: () => 5 }); });

  it('stores, then is idempotent per (target, sourceRevision, content hash)', async () => {
    const input = { kind: 'sbom' as const, content: uploadFixture('spdx-2.3-syft.json'), sourceRevision: SHA };
    const first = await svc.ingest(ctx, target, input);
    expect(first).toMatchObject({ outcome: 'stored', sourceRevision: SHA, format: 'spdx-2.3', components: 4, detectRequested: true });
    expect(first.sbomId).toBe(first.uploadId);
    expect((await sboms.latest(ctx, target.id))?.id).toBe(first.sbomId);
    expect(pipeline.events).toEqual([{ tenantId: T, targetId: target.id, sbomId: first.sbomId, sourceRevision: SHA, previousSbomId: null }]);

    const again = await svc.ingest(ctx, target, input);
    expect(again).toMatchObject({ outcome: 'duplicate', sbomId: first.sbomId, uploadId: first.uploadId });
    expect(pipeline.events).toHaveLength(2); // re-signal (harmless) while it is still the latest

    // Same content for another commit: a new upload id, but the inventory did not change.
    const other = await svc.ingest(ctx, target, { ...input, sourceRevision: 'f'.repeat(40) });
    expect(other).toMatchObject({ outcome: 'unchanged', sbomId: first.sbomId, detectRequested: false });
    expect(other.uploadId).not.toBe(first.uploadId);
    expect(pipeline.events).toHaveLength(2);
  });

  it('a changed inventory is a new SBOM version and starts detect with the previous id', async () => {
    const before = (await sboms.latest(ctx, target.id))!;
    const r = await svc.ingest(ctx, target, { kind: 'files', files: [file('package-lock.json', packageLock({ lodash: '4.17.21' }))], sourceRevision: 'e'.repeat(40) });
    expect(r).toMatchObject({ outcome: 'stored', format: 'files', components: 1 });
    expect(pipeline.events.at(-1)).toEqual({ tenantId: T, targetId: target.id, sbomId: r.sbomId, sourceRevision: 'e'.repeat(40), previousSbomId: before.id });
  });

  it('a pipeline failure after storing is recovered by the retry (duplicate re-signals detect)', async () => {
    pipeline.failNext = 1;
    const input = { kind: 'files' as const, files: [file('go.mod', 'module x\n\ngo 1.22\n'), file('package-lock.json', packageLock({ lodash: '4.17.19' }))], sourceRevision: 'd'.repeat(40) };
    await expect(svc.ingest(ctx, target, input)).rejects.toThrow('pipeline unavailable');
    const n = pipeline.events.length;
    const retry = await svc.ingest(ctx, target, input);
    expect(retry.outcome).toBe('duplicate');
    expect(pipeline.events).toHaveLength(n + 1);
  });

  it('is tenant-isolated (RLS): another tenant sees none of these SBOMs', async () => {
    const other = tenantContext('t-other');
    expect(await sboms.latest(other, target.id)).toBeNull();
    await expect(svc.ingest(other, target, { kind: 'sbom', content: uploadFixture('cyclonedx-1.4.json') })).rejects.toThrow('another tenant');
  });
});

describe('pipeline', () => {
  const e = { tenantId: T, targetId: 'tgt-upl', sbomId: 'sbom_upl_x', sourceRevision: SHA, previousSbomId: null };
  it('signal-with-start of the tenant detect daemon, the same hand-off as notifyDetect', async () => {
    expect(detectRequestForUpload(e)).toEqual({
      workflowType: 'detectWorkflow',
      workflowId: `detect:${T}`,
      taskQueue: 'vc-detect',
      args: [{ tenantId: T, targetIds: [], advisoryCursor: null }],
      signal: 'targetsChanged',
      signalArgs: [{ targetIds: ['tgt-upl'] }],
    });
    const calls: unknown[] = [];
    await new TemporalUploadPipeline({ workflow: { signalWithStart: async (type, o) => { calls.push([type, o]); } } }).sbomUploaded(e);
    expect(calls).toEqual([['detectWorkflow', { workflowId: `detect:${T}`, taskQueue: 'vc-detect', args: [{ tenantId: T, targetIds: [], advisoryCursor: null }], signal: 'targetsChanged', signalArgs: [{ targetIds: ['tgt-upl'] }] }]]);
  });
});
