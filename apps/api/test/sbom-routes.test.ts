import { createHash, generateKeyPairSync } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import { Ed25519Signer, readStoredZip, verifyDsse, type BundleIndex } from '@cvecatcher/comply';
import { sampleAsset, sampleSbom, sampleTarget, tenantContext, T, ADV_LOG4J, sampleFinding } from '@cvecatcher/contracts/fakes';
import type { Role } from '../src/rbac.js';
import { createRouter, createApiServer } from '../src/server.js';
import { sbomRoutes, type SbomRouteOptions } from '../src/routes/sbom.js';
import { startWorld, tokenFor, type World } from './helpers.js';

const REV = '0123456789abcdef0123456789abcdef01234567';
const signer = new Ed25519Signer('sbom-key-1', generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString());
const SECRET = 'ghp_' + 'z'.repeat(36);

interface SbomWorld {
  w: World;
  server: Server;
  call(path: string, roles?: Role[]): Promise<{ status: number; text: string; json: any; headers: Headers; bytes: Buffer }>;
  close(): Promise<void>;
}

async function sbomWorld(opts: { entitlements?: string[]; signer?: boolean } = {}): Promise<SbomWorld> {
  const w = await startWorld({ entitlements: opts.entitlements ?? ['detect', 'comply'] });
  await w.close();
  const ctx = tenantContext(T);
  const pay = sampleTarget({ id: 'tgt-payments', ref: 'acme/payments' });
  const web = sampleTarget({ id: 'tgt-web', ref: 'acme/web' });
  const empty = sampleTarget({ id: 'tgt-empty', ref: 'acme/empty' });
  for (const t of [pay, web, empty]) await w.targets.upsert(ctx, t);
  const log4j = sampleAsset('org.apache.logging.log4j:log4j-core', '2.14.1', 'maven', { location: { targetId: 'tgt-payments', manifestPath: 'pom.xml', direct: true } });
  await w.sboms.put(ctx, sampleSbom([sampleAsset('lodash', '4.17.20'), log4j], { id: 'sbom-pay-1', sourceRevision: REV, generatedAt: '2026-11-01T00:00:00.000Z' }));
  await w.sboms.put(ctx, sampleSbom([sampleAsset('lodash', '4.17.21'), log4j], { id: 'sbom-pay-2', sourceRevision: REV, generatedAt: '2026-11-20T00:00:00.000Z' }));
  await w.sboms.put(ctx, sampleSbom([sampleAsset('react', '18.2.0', 'npm', { location: { targetId: 'tgt-web', manifestPath: 'package-lock.json', direct: true } })], { id: 'sbom-web-1', targetId: 'tgt-web', sourceRevision: REV }));
  // Another tenant's repository and SBOM: never reachable.
  const other = tenantContext('t-other');
  await w.targets.upsert(other, sampleTarget({ id: 'tgt-other', tenantId: 't-other', ref: 'evil/repo' }));
  await w.sboms.put(other, sampleSbom([sampleAsset('lodash', '1.0.0')], { id: 'sbom-other', tenantId: 't-other', targetId: 'tgt-other', sourceRevision: REV }));
  await w.findings.upsert(ctx, sampleFinding(log4j, ADV_LOG4J, { state: 'AFFECTED' }));

  const options: SbomRouteOptions = { targets: w.targets, sboms: w.sboms, ...(opts.signer === false ? {} : { signer }) };
  const server = createApiServer(w.deps, createRouter(w.deps, sbomRoutes(options)));
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    w,
    server,
    async call(path, roles = ['security-admin']) {
      const res = await fetch(base + path, { headers: { authorization: `Bearer ${tokenFor({ roles })}` } });
      const bytes = Buffer.from(await res.arrayBuffer());
      const text = bytes.toString('utf8');
      let json: unknown = null;
      try {
        json = JSON.parse(text);
      } catch {
        json = null;
      }
      return { status: res.status, text, json, headers: res.headers, bytes };
    },
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

let world: SbomWorld | undefined;
afterEach(async () => {
  await world?.close();
  world = undefined;
});

const ROUTES = ['/v1/sbom/repos/tgt-payments', '/v1/sbom/repos/tgt-payments/cra?manufacturerName=Acme&mainEstablishment=DE&contactPoint=psirt@acme.example&productName=Payments', '/v1/sbom/bundle'];

describe('RBAC like /v1/comply/*', () => {
  it('allows security-admin and tenant-admin; denies viewer, team-owner, platform-admin', async () => {
    world = await sbomWorld();
    for (const path of ROUTES) {
      for (const role of ['security-admin', 'tenant-admin'] as Role[]) expect((await world.call(path, [role])).status, `${role} ${path}`).toBe(200);
      for (const role of ['viewer', 'team-owner', 'platform-admin'] as Role[]) {
        const r = await world.call(path, [role]);
        expect(r.status, `${role} ${path}`).toBe(403);
        expect(r.json).toEqual({ error: 'forbidden', details: { permission: 'comply.read' } });
      }
    }
  });

  it('needs no Comply entitlement: a detect-only workspace downloads single SBOM, CRA draft and bundle', async () => {
    world = await sbomWorld({ entitlements: ['detect'] });
    for (const path of ROUTES) expect((await world.call(path)).status, path).toBe(200);
  });
});

describe('GET /v1/sbom/repos/:targetId', () => {
  it('serves the latest SBOM as CycloneDX 1.6 by default and SPDX 2.3 on request', async () => {
    world = await sbomWorld();
    const cdx = await world.call('/v1/sbom/repos/tgt-payments');
    expect(cdx.headers.get('content-type')).toBe('application/vnd.cyclonedx+json; version=1.6');
    expect(cdx.headers.get('x-sbom-id')).toBe('sbom-pay-2');
    expect(cdx.headers.get('x-sbom-sha256')).toBe(createHash('sha256').update(cdx.text).digest('hex'));
    expect(cdx.json.specVersion).toBe('1.6');
    expect(cdx.json.components.map((c: { purl: string }) => c.purl)).toContain('pkg:npm/lodash@4.17.21');
    const spdx = await world.call('/v1/sbom/repos/tgt-payments?format=spdx');
    expect(spdx.headers.get('content-type')).toBe('application/spdx+json');
    expect(spdx.json.spdxVersion).toBe('SPDX-2.3');
    expect((await world.call('/v1/sbom/repos/tgt-payments?format=xml')).status).toBe(400);
  });

  it('serves a given scan, but only of that repository and tenant', async () => {
    world = await sbomWorld();
    const old = await world.call('/v1/sbom/repos/tgt-payments?sbomId=sbom-pay-1');
    expect(old.json.components.map((c: { purl: string }) => c.purl)).toContain('pkg:npm/lodash@4.17.20');
    expect((await world.call('/v1/sbom/repos/tgt-payments?sbomId=sbom-web-1')).status).toBe(404);
    expect((await world.call('/v1/sbom/repos/tgt-payments?sbomId=sbom-other')).status).toBe(404);
    expect((await world.call('/v1/sbom/repos/tgt-other')).status).toBe(404);
    expect((await world.call('/v1/sbom/repos/tgt-empty')).json).toEqual({ error: 'SBOM not found' });
  });

  it('returns a signed attestation that verifies, or 501 without a signer', async () => {
    world = await sbomWorld();
    const r = await world.call('/v1/sbom/repos/tgt-payments?attestation=true&format=spdx');
    expect(r.headers.get('content-type')).toBe('application/vnd.dsse.envelope.v1+json');
    const st = verifyDsse(r.json, signer.publicKeyPem(), 'sbom-key-1');
    expect(st?.predicateType).toBe('https://spdx.dev/Document/v2.3');
    await world.close();
    world = await sbomWorld({ signer: false });
    expect((await world.call('/v1/sbom/repos/tgt-payments?attestation=true')).status).toBe(501);
  });
});

describe('GET /v1/sbom/repos/:targetId/cra', () => {
  it('returns SBOM references, per-component status and the named unknowns', async () => {
    world = await sbomWorld();
    const r = await world.call(ROUTES[1]!);
    expect(r.json.kind).toBe('cra_sbom_evidence');
    expect(r.json.sbom.map((s: { format: string }) => s.format)).toEqual(['CycloneDX 1.6', 'SPDX 2.3']);
    expect(r.json.statusCounts.affected).toBe(1);
    expect((await world.call('/v1/sbom/repos/tgt-payments/cra')).status).toBe(400);
  });
});

describe('GET /v1/sbom/bundle', () => {
  it('zips every repository latest SBOM with an index, lists unscanned repositories, and audits the export', async () => {
    world = await sbomWorld();
    const r = await world.call('/v1/sbom/bundle?format=both&signed=true');
    expect(r.headers.get('content-type')).toBe('application/zip');
    expect(r.headers.get('content-disposition')).toMatch(/^attachment; filename="sbom-bundle-\d{4}-\d{2}-\d{2}\.zip"$/);
    const zip = r.bytes;
    const body = { sha256: createHash('sha256').update(zip).digest('hex') };
    expect(r.headers.get('x-sbom-bundle-sha256')).toBe(body.sha256);
    const files = readStoredZip(zip);
    const index = JSON.parse(new TextDecoder().decode(files.get('index.json'))) as BundleIndex;
    expect(index.repos.map((x) => [x.repo, x.status, x.sbomId ?? null])).toEqual([
      ['acme/empty', 'no-sbom', null],
      ['acme/payments', 'ok', 'sbom-pay-2'],
      ['acme/web', 'ok', 'sbom-web-1'],
    ]);
    expect(index.repos[1]!.files).toHaveLength(4);
    expect(JSON.stringify(index)).not.toContain('evil/repo');
    const ev = (world.w.audit.events.get(T) ?? []).filter((e) => e.action === 'sbom.bundle_exported');
    expect(ev).toHaveLength(1);
    expect(ev[0]!.data).toMatchObject({ repos: 3, withSbom: 2, signed: true, sha256: body.sha256 });
    expect((await world.call('/v1/sbom/bundle?format=pdf')).status).toBe(400);
  });

  it('never puts secrets or tokens in any export', async () => {
    world = await sbomWorld();
    for (const path of [...ROUTES, '/v1/sbom/repos/tgt-payments?format=spdx']) {
      const r = await world.call(path);
      expect(r.text).not.toContain(SECRET);
      expect(r.text).not.toMatch(/Bearer |ghs_|ghp_|-----BEGIN/);
    }
  });
});
