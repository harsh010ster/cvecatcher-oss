/**
 * POST /v1/targets/:targetId/uploads. RBAC, idempotency and storage on PGlite with the real UploadIngestService.
 * The route is not in ROUTES yet (integrator wiring), so the test serves it with its own Router.
 */
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { T, fixedClock, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import type { ManifestDeclaration } from '@cvecatcher/contracts';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { INVENTORY_MIGRATIONS_DIR, PgSbomRepository, PgTargetRepository } from '@cvecatcher/inventory';
// TODO: import from '@cvecatcher/inventory' once its barrel exports './upload/index.js'.
import { RecordingUploadPipeline, UploadIngestService, UploadInventorySource, createReadersOnlyDirectoryInventory } from '@cvecatcher/inventory';
import type { ApiDeps } from '../src/deps.js';
import { Router } from '../src/router.js';
import { ROUTES, createApiServer } from '../src/server.js';
import { type UploadRouteDeps } from '../src/routes/uploads.js';
import { NOW, asRole, startWorld, type World } from './helpers.js';

const SHA = '0123456789abcdef0123456789abcdef01234567';
const TARGET = sampleTarget({ id: 'tgt-upl', ref: 'upload:acme/payments' });
const CDX = { bomFormat: 'CycloneDX', specVersion: '1.5', metadata: { tools: { components: [{ name: 'cdxgen', version: '11.0.0' }] } }, components: [
  { 'bom-ref': 'a', name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20' },
] };
const SPDX = { spdxVersion: 'SPDX-2.3', SPDXID: 'SPDXRef-DOCUMENT', creationInfo: { creators: ['Tool: syft-1.18.1'] }, packages: [
  { SPDXID: 'SPDXRef-p1', name: 'requests', versionInfo: '2.25.0', externalRefs: [{ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: 'pkg:pypi/requests@2.25.0' }] },
] };
const LOCK = JSON.stringify({ name: 'app', lockfileVersion: 3, packages: { '': { dependencies: { 'left-pad': '1.3.0' } }, 'node_modules/left-pad': { version: '1.3.0' } } });
const npmLock = {
  ecosystem: 'npm' as const,
  matches: (p: string) => /(^|\/)package-lock\.json$/.test(p),
  parse(relPath: string, content: string): ManifestDeclaration[] {
    const doc = JSON.parse(content) as { packages: Record<string, { version?: string }> };
    return Object.entries(doc.packages).filter(([k]) => k.startsWith('node_modules/')).map(([k, v]) => ({ name: k.slice(13), constraint: v.version!, resolved: v.version!, direct: true, manifestPath: relPath }));
  },
  lockfile: { addMissing: true },
};

let db: Db;
let world: World;
let server: Server;
let base: string;
let sboms: PgSbomRepository;
const pipeline = new RecordingUploadPipeline();

async function serve(deps: ApiDeps): Promise<{ server: Server; base: string }> {
  const s = createApiServer(deps, new Router([...ROUTES])); // uploadRoutes are part of ROUTES since the integration
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  return { server: s, base: `http://127.0.0.1:${(s.address() as AddressInfo).port}` };
}

beforeAll(async () => {
  db = await createPgliteDb();
  await migrate(db, [INVENTORY_MIGRATIONS_DIR]);
  const targets = new PgTargetRepository(db);
  sboms = new PgSbomRepository(db);
  await targets.upsert(tenantContext(T), TARGET);
  const clock = fixedClock(NOW);
  const source = new UploadInventorySource({ clock, sboms, directory: createReadersOnlyDirectoryInventory({ clock, manifestSources: [npmLock] }) });
  const extra: UploadRouteDeps = { targets, uploads: new UploadIngestService({ source, sboms, pipeline }) };
  world = await startWorld({ deps: { ...extra, sboms } as Partial<ApiDeps> });
  ({ server, base } = await serve(world.deps));
});
afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  await world.close();
  await db.close();
});

async function post(path: string, init: { token?: string | null; json?: unknown; body?: BodyInit; contentType?: string; base?: string } = {}) {
  const headers: Record<string, string> = {};
  if (init.token !== null) headers['authorization'] = `Bearer ${init.token ?? asRole('tenant-admin')}`;
  let body: BodyInit | undefined = init.body;
  if (init.json !== undefined) {
    body = JSON.stringify(init.json);
    headers['content-type'] = 'application/json';
  }
  if (init.contentType) headers['content-type'] = init.contentType;
  const res = await fetch((init.base ?? base) + path, { method: 'POST', headers, ...(body !== undefined ? { body } : {}) });
  const text = await res.text();
  return { status: res.status, json: text ? (JSON.parse(text) as Record<string, any>) : null };
}
const UPLOADS = `/v1/targets/${TARGET.id}/uploads`;

describe('RBAC', () => {
  it('requires a token and the upload permission (tenant-admin until a CI role exists)', async () => {
    expect((await post(UPLOADS, { token: null, json: { sbom: CDX } })).status).toBe(401);
    for (const role of ['viewer', 'team-owner', 'security-admin'] as const) {
      const r = await post(UPLOADS, { token: asRole(role), json: { sbom: CDX } });
      expect([role, r.status, r.json?.['details']]).toEqual([role, 403, { permission: 'teams.write' }]);
    }
    expect(pipeline.events).toHaveLength(0);
  });
});

describe('uploads', () => {
  it('stores a CycloneDX SBOM (201), then the same upload is idempotent (200 duplicate)', async () => {
    const first = await post(UPLOADS, { json: { sbom: CDX, sourceRevision: SHA } });
    expect(first.status).toBe(201);
    expect(first.json).toMatchObject({ targetId: TARGET.id, outcome: 'stored', sourceRevision: SHA, format: 'cyclonedx-1.5', components: 1, detectRequested: true });
    const stored = await sboms.get(tenantContext(T), first.json!['sbomId']);
    expect(stored?.generator).toEqual({ name: 'upload/cdxgen', version: '11.0.0' });
    expect(stored?.components.map((c) => c.purl)).toEqual(['pkg:npm/lodash@4.17.20']);

    const again = await post(UPLOADS, { json: { sbom: CDX, sourceRevision: SHA } });
    expect(again.status).toBe(200);
    expect(again.json).toMatchObject({ outcome: 'duplicate', sbomId: first.json!['sbomId'] });
    const audits = (await world.audit.list(T)).filter((e) => e.action === 'inventory.upload');
    expect(audits.map((e) => e.data['outcome'])).toEqual(['stored', 'duplicate']);
    expect(JSON.stringify(audits)).not.toContain('lodash');
  });

  it('accepts a raw SPDX body (application/spdx+json) with sourceRevision in the query', async () => {
    const r = await post(`${UPLOADS}?sourceRevision=${'b'.repeat(40)}`, { body: JSON.stringify(SPDX), contentType: 'application/spdx+json' });
    expect(r.status).toBe(201);
    expect(r.json).toMatchObject({ outcome: 'stored', format: 'spdx-2.3', sourceRevision: 'b'.repeat(40) });
    expect(pipeline.events.at(-1)).toMatchObject({ tenantId: T, targetId: TARGET.id, sbomId: r.json!['sbomId'] });
  });

  it('accepts dependency files as multipart (filename = repo-relative path)', async () => {
    const form = new FormData();
    form.append('sourceRevision', 'c'.repeat(40));
    form.append('file', new Blob([LOCK]), 'services/web/package-lock.json');
    const r = await post(UPLOADS, { body: form });
    expect(r.status).toBe(201);
    expect(r.json).toMatchObject({ outcome: 'stored', format: 'files', components: 1 });
    const stored = await sboms.get(tenantContext(T), r.json!['sbomId']);
    expect(stored?.components.map((c) => [c.purl, c.location.manifestPath])).toEqual([['pkg:npm/left-pad@1.3.0', 'services/web/package-lock.json']]);
  });

  it('accepts dependency files as JSON (UTF-8 or base64)', async () => {
    const r = await post(UPLOADS, { json: { files: [{ path: 'package-lock.json', contentBase64: Buffer.from(LOCK).toString('base64') }, { path: 'go.mod', content: 'module x\n' }] } });
    expect(r.status).toBe(201);
    expect(r.json!['sourceRevision']).toMatch(/^upload-[0-9a-f]{16}$/);
  });

  it('rejects source files, traversal and bad SHAs (400) without storing or starting anything', async () => {
    const n = pipeline.events.length;
    const src = await post(UPLOADS, { json: { files: [{ path: 'src/app.js', content: 'const secret = 1' }] } });
    expect([src.status, src.json?.['details']]).toEqual([400, { code: 'not-a-dependency-file', path: 'src/app.js' }]);
    expect(JSON.stringify(src.json)).not.toContain('secret');
    const form = new FormData();
    form.append('file', new Blob(['{}']), '../../etc/package.json');
    const trav = await post(UPLOADS, { body: form });
    expect([trav.status, trav.json?.['details']?.['code']]).toEqual([400, 'invalid-path']);
    const sha = await post(UPLOADS, { json: { sbom: CDX, sourceRevision: 'main' } });
    expect([sha.status, sha.json?.['details']?.['code']]).toEqual([400, 'invalid-source-revision']);
    const both = await post(UPLOADS, { json: { sbom: CDX, files: [] } });
    expect(both.status).toBe(400);
    expect(pipeline.events.length).toBe(n);
  });

  it('404 unknown target, 415 unsupported body, 413 oversize, 503 when not configured', async () => {
    expect((await post('/v1/targets/nope/uploads', { json: { sbom: CDX } })).status).toBe(404);
    expect((await post(UPLOADS, { body: '<bom/>', contentType: 'application/xml' })).status).toBe(415);
    expect((await post(UPLOADS, { json: { sbom: { bomFormat: 'CycloneDX', specVersion: '1.2' } } })).json?.['details']).toEqual({ code: 'unsupported-sbom-format' });

    const small = await serve({ ...world.deps, uploadMaxBodyBytes: 64 } as ApiDeps);
    const big = await post(UPLOADS, { json: { sbom: CDX }, base: small.base });
    await new Promise<void>((r) => small.server.close(() => r()));
    expect(big.status).toBe(413);

    const bare = await serve({ ...world.deps, uploads: undefined } as ApiDeps);
    const off = await post(UPLOADS, { json: { sbom: CDX }, base: bare.base });
    await new Promise<void>((r) => bare.server.close(() => r()));
    expect(off.status).toBe(503);
  });

  it('never logs uploaded content', () => {
    const logs = JSON.stringify(world.logger.lines);
    expect(logs).not.toMatch(/left-pad|lodash|requests@|const secret/);
  });
});
