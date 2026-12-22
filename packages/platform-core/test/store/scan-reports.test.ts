import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { FindingWithSuppression } from '@cvecatcher/contracts';
import { ADV_LODASH, sampleAsset, sampleFinding, tenantContext } from '@cvecatcher/contracts/fakes';
import { buildScanReport, groupGaps, PgScanReportRepository, scanReportId, type BuildScanReportInput } from '../../src/store/scan-reports.js';
import { LocalKms } from '../../src/kms/index.js';
import type { Db } from '../../src/runtime/db.js';
import { freshDb } from '../tenancy/db-fixture.js';

let db: Db;
beforeEach(async () => { db = await freshDb(); });
afterEach(async () => { await db.close(); });

const T = 't-acme';
const ctx = tenantContext(T);

function finding(name: string, version: string, over: Partial<FindingWithSuppression> = {}, path = 'package-lock.json'): FindingWithSuppression {
  const asset = { ...sampleAsset(name, version), id: `${name}@${version}:${path}`, location: { ...sampleAsset(name, version).location, manifestPath: path } };
  const f = sampleFinding(asset, ADV_LODASH, { state: 'AFFECTED' });
  return { ...f, id: `f-${name}-${version}-${path}`, tenantId: T, ...over };
}

function input(over: Partial<BuildScanReportInput> = {}): BuildScanReportInput {
  return {
    tenantId: T, targetId: 'tg-1', targetRef: 'acme/payments', checkId: 'scan:2026-12-01T06:00:00.000Z:tg-1', scannedAt: '2026-12-01T06:00:00.000Z', revision: 'abc123',
    findings: [
      finding('lodash', '4.17.20'),
      finding('lodash', '4.17.20', {}, 'web/package-lock.json'),
      finding('yaml', '1.0.0', { suppression: { kind: 'snooze', until: '2027-01-01T00:00:00.000Z', reason: 'r', by: 'u', at: '2026-11-01T00:00:00.000Z' } }),
      finding('minimist', '0.0.8', { state: 'NOT_AFFECTED' }),
    ],
    coverage: { checked: 90, total: 100 },
    gaps: [
      { kind: 'unsupported-ecosystem', ecosystem: 'nuget', basename: 'app.csproj', entries: 1, components: 6 },
      { kind: 'unsupported-ecosystem', ecosystem: 'hex', basename: 'mix.lock', entries: 1, components: 3 },
      { kind: 'parse-error', ecosystem: null, basename: 'pom.xml', entries: 1, components: 1 },
    ],
    ...over,
  };
}

describe('buildScanReport', () => {
  it('one row per advisory + package version + repository, with its status then; gaps grouped by kind', () => {
    const r = buildScanReport(input());
    expect(r.id).toBe(scanReportId('tg-1', 'scan:2026-12-01T06:00:00.000Z:tg-1'));
    expect(r.findings.map((f) => [f.packageName, f.status, f.files.length])).toEqual([
      ['lodash', 'open', 2], ['minimist', 'not-affected', 1], ['yaml', 'snoozed', 1],
    ]);
    expect(r.counts).toMatchObject({ found: 3, open: 1, snoozed: 1, notAffected: 1, accepted: 0, fixed: 0, notChecked: 10 });
    expect(r.gaps).toEqual([
      { kind: 'unsupported-ecosystem', entries: 2, components: 9, files: ['app.csproj', 'mix.lock'], ecosystems: ['hex', 'nuget'] },
      { kind: 'parse-error', entries: 1, components: 1, files: ['pom.xml'], ecosystems: [] },
    ]);
    expect(r.coverage).toEqual({ checked: 90, total: 100 });
  });

  it('is deterministic: input order does not change the report', () => {
    const a = buildScanReport(input());
    const b = buildScanReport(input({ findings: [...input().findings].reverse(), gaps: [...input().gaps!].reverse() }));
    expect(JSON.stringify(b)).toBe(JSON.stringify(a));
  });

  it('ignores findings of another workspace', () => {
    const r = buildScanReport(input({ findings: [finding('lodash', '4.17.20', { tenantId: 't-other' })] }));
    expect(r.findings).toEqual([]);
    expect(groupGaps([])).toEqual([]);
  });
});

describe('PgScanReportRepository', () => {
  it('records, lists newest first (per repository too), gets one, and keeps the latest per repository', async () => {
    const repo = new PgScanReportRepository(db, { fieldCipher: null });
    const r1 = buildScanReport(input());
    const r2 = buildScanReport(input({ checkId: 'c-2', scannedAt: '2026-12-02T06:00:00.000Z' }));
    const r3 = buildScanReport(input({ targetId: 'tg-2', targetRef: 'acme/web', checkId: 'c-3', scannedAt: '2026-12-01T07:00:00.000Z' }));
    for (const r of [r1, r2, r3]) await repo.record(ctx, r);
    await repo.record(ctx, r1); // a retry replaces
    expect((await repo.list(ctx)).map((r) => r.id)).toEqual([r2.id, r3.id, r1.id]);
    expect((await repo.list(ctx, { targetId: 'tg-1' })).map((r) => r.id)).toEqual([r2.id, r1.id]);
    expect((await repo.list(ctx, { limit: 1 })).map((r) => r.id)).toEqual([r2.id]);
    expect((await repo.list(ctx, { before: r2.scannedAt })).map((r) => r.id)).toEqual([r3.id, r1.id]);
    expect((await repo.latestPerTarget(ctx)).map((r) => r.id)).toEqual([r2.id, r3.id]);
    expect(await repo.get(ctx, r1.id)).toEqual(r1);
    expect(await repo.get(tenantContext('t-other'), r1.id)).toBeNull();
    expect(await repo.list(tenantContext('t-other'))).toEqual([]);
  });

  it('seals the body with the workspace key when a KMS is configured (no package names in the row)', async () => {
    new LocalKms(db, new Uint8Array(32).fill(7));
    const repo = new PgScanReportRepository(db);
    const r = buildScanReport(input());
    await repo.record(ctx, r);
    const raw = await db.admin((sql) => sql.query<{ body: unknown; body_enc: Uint8Array | null }>(`SELECT body, body_enc FROM scan_reports WHERE id = $1`, [r.id]));
    expect(raw.rows[0]!.body).toBeNull();
    expect(raw.rows[0]!.body_enc).not.toBeNull();
    expect(Buffer.from(raw.rows[0]!.body_enc!).toString('latin1')).not.toContain('lodash');
    expect(await repo.get(ctx, r.id)).toEqual(r);
  });

  it('prune deletes reports past the history window', async () => {
    const repo = new PgScanReportRepository(db, { fieldCipher: null, historyDays: () => 30 });
    await repo.record(ctx, buildScanReport(input({ checkId: 'old', scannedAt: '2026-10-01T00:00:00.000Z' })));
    await repo.record(ctx, buildScanReport(input({ checkId: 'new', scannedAt: '2026-11-30T00:00:00.000Z' })));
    expect(await repo.prune('2026-12-04T00:00:00.000Z')).toBe(1);
    expect((await repo.list(ctx)).map((r) => r.checkId)).toEqual(['new']);
  });
});
