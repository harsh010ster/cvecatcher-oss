/**
 * SBOM downloads for every connected repository (contracts "SBOM export (CycloneDX + SPDX)").
 *
 *   GET /v1/sbom/repos/:targetId?format=cyclonedx|spdx[&sbomId=][&attestation=true]
 *        The latest SBOM of the repository (or the given scan's, which must belong to it) as CycloneDX 1.6 JSON or
 *        SPDX 2.3 JSON. With attestation=true: the DSSE envelope (in-toto statement whose predicate is that document),
 *        when the deployment has a signer (501 otherwise).
 *   GET /v1/sbom/repos/:targetId/cra?manufacturerName=&mainEstablishment=&contactPoint=&productName=[&productVersion=]
 *        CRA technical-documentation section: SBOM references, per-component vulnerability status with VEX, named
 *        unknowns (gaps, uncertain versions, packages only an existing SBOM lists).
 *   GET /v1/sbom/bundle?format=cyclonedx,spdx[&signed=true]
 *        Every active repository's latest SBOM in one zip with index.json / INDEX.md, for a release or an audit.
 *        Audited (counts and the zip's sha256 only).
 *
 * RBAC like /v1/comply/*: `comply.read` (security-admin, tenant-admin). No product entitlement is needed;
 * every workspace can download (the `comply` feature flag stays as the operator kill switch, applied in routes/flags.ts).
 * Tenant: the principal's (ctx.tenant). Stored SBOMs are read (and decrypted by the store, WP-119) inside the request
 * and never cached; nothing is written back.
 *
 * Registration: `...sbomRoutes({ targets, sboms, signer, external })` in createRouter, where `targets`
 * has list() (PgTargetRepository). The bundle is the zip itself (application/zip, attachment), with its sha256 in
 * `X-Sbom-Bundle-Sha256`.
 */
import { createHash } from 'node:crypto';
import { sha256Hex, type Finding, type Sbom, type Target, type TenantContext } from '@cvecatcher/contracts';
import {
  AttestationError,
  buildCraSbomEvidence,
  buildSbomBundle,
  CraInputError,
  exportCycloneDx16,
  exportSpdx23,
  SbomExportError,
  serializeSbomDocument,
  signSbomExport,
  type ComponentFacts,
  type CraManufacturer,
  type CraProductInfo,
  type ExternalSbomEvidence,
  type SbomExportFormat,
  type Signer,
} from '@cvecatcher/comply';
import { collectFindings } from '../findings-query.js';
import { HttpError } from '../http.js';
import type { RequestContext, Route } from '../router.js';

export interface SbomRouteOptions {
  /** Repository targets of the tenant; list() returns active targets only (the bundle covers those). */
  targets: { get(ctx: TenantContext, targetId: string): Promise<Target | null>; list(ctx: TenantContext): Promise<Target[]> };
  sboms: { get(ctx: TenantContext, sbomId: string): Promise<Sbom | null>; latest(ctx: TenantContext, targetId: string): Promise<Sbom | null> };
  /** Signs attestations (KMS-backed in production). Without it, attestation=true / signed=true answer 501. */
  signer?: Signer;
  /** Licences / hashes / suppliers where known (not in the Asset contract yet). */
  facts?(ctx: TenantContext, sbom: Sbom): Promise<ReadonlyMap<string, ComponentFacts>>;
  /** Latest existing-SBOM comparison of a target (packages only an existing SBOM lists), when stored. */
  external?(ctx: TenantContext, targetId: string): Promise<ExternalSbomEvidence | null>;
  /** CRA defaults (as ApiDeps.craDefaults for /v1/comply/cra). */
  craDefaults?: { manufacturer?: Partial<CraManufacturer>; product?: CraProductInfo };
}


const CONTENT_TYPE: Record<SbomExportFormat, string> = {
  cyclonedx: 'application/vnd.cyclonedx+json; version=1.6',
  spdx: 'application/spdx+json',
};
const EXT: Record<SbomExportFormat, string> = { cyclonedx: 'cdx.json', spdx: 'spdx.json' };
const MAX_BUNDLE_REPOS = 2000;

function formatParam(ctx: RequestContext): SbomExportFormat {
  const f = ctx.url.searchParams.get('format') ?? 'cyclonedx';
  if (f !== 'cyclonedx' && f !== 'spdx') throw new HttpError(400, 'format must be cyclonedx or spdx');
  return f;
}

function boolParam(ctx: RequestContext, name: string): boolean {
  const v = ctx.url.searchParams.get(name);
  if (v === null || v === 'false' || v === '0') return false;
  if (v === 'true' || v === '1') return true;
  throw new HttpError(400, `${name} must be true or false`);
}

/** The repository and the requested SBOM, both of the caller's tenant; 404 for anything else. */
async function load(ctx: RequestContext, opts: SbomRouteOptions): Promise<{ target: Target; sbom: Sbom }> {
  const targetId = ctx.params['targetId']!;
  const target = await opts.targets.get(ctx.tenant, targetId);
  if (!target || target.tenantId !== ctx.tenant.tenantId) throw new HttpError(404, 'repository not found');
  const sbomId = ctx.url.searchParams.get('sbomId');
  const sbom = sbomId ? await opts.sboms.get(ctx.tenant, sbomId) : await opts.sboms.latest(ctx.tenant, target.id);
  if (!sbom || sbom.targetId !== target.id || sbom.tenantId !== ctx.tenant.tenantId) throw new HttpError(404, 'SBOM not found');
  return { target, sbom };
}

function safeName(ref: string): string {
  return ref.replace(/[^A-Za-z0-9._-]+/g, '_').slice(0, 80) || 'repo';
}

function craParty(ctx: RequestContext, opts: SbomRouteOptions): { manufacturer: CraManufacturer; product: CraProductInfo } {
  const q = ctx.url.searchParams;
  const d = opts.craDefaults ?? ctx.deps.craDefaults ?? {};
  const manufacturer = {
    name: q.get('manufacturerName') ?? d.manufacturer?.name,
    mainEstablishment: q.get('mainEstablishment') ?? d.manufacturer?.mainEstablishment,
    contactPoint: q.get('contactPoint') ?? d.manufacturer?.contactPoint,
  };
  const productName = q.get('productName') ?? d.product?.name;
  const productVersion = q.get('productVersion') ?? d.product?.version;
  if (!manufacturer.name || !manufacturer.mainEstablishment || !manufacturer.contactPoint || !productName) {
    throw new HttpError(400, 'manufacturerName, mainEstablishment, contactPoint and productName are required (query or server defaults)');
  }
  if (!/^[A-Z]{2}$/.test(manufacturer.mainEstablishment)) throw new HttpError(400, 'mainEstablishment must be an ISO 3166-1 alpha-2 code');
  return { manufacturer: manufacturer as CraManufacturer, product: { ...d.product, name: productName, ...(productVersion ? { version: productVersion } : {}) } };
}

function exportError(e: unknown): never {
  if (e instanceof SbomExportError || e instanceof AttestationError) throw new HttpError(422, e.message);
  if (e instanceof CraInputError) throw new HttpError(400, e.message);
  throw e;
}

export function sbomRoutes(opts: SbomRouteOptions): Route[] {
  return [
    {
      method: 'GET',
      path: '/v1/sbom/repos/:targetId',
      permission: 'comply.read',
      async handler(ctx) {
        const format = formatParam(ctx);
        const attestation = boolParam(ctx, 'attestation');
        if (attestation && !opts.signer) throw new HttpError(501, 'SBOM signing is not configured on this API instance');
        const { target, sbom } = await load(ctx, opts);
        const facts = opts.facts ? await opts.facts(ctx.tenant, sbom) : undefined;
        try {
          const doc = format === 'cyclonedx' ? exportCycloneDx16(sbom, target, facts) : exportSpdx23(sbom, target, facts);
          const text = serializeSbomDocument(doc);
          const name = `${safeName(target.ref)}-${sbom.id}.${EXT[format]}`;
          if (attestation) {
            const env = serializeSbomDocument(await signSbomExport(doc, format, sbom, target, opts.signer!));
            return { text: env, contentType: 'application/vnd.dsse.envelope.v1+json', headers: { 'Content-Disposition': `attachment; filename="${name}.dsse.json"`, 'X-Sbom-Id': sbom.id, 'X-Sbom-Sha256': sha256Hex(text) } };
          }
          return { text, contentType: CONTENT_TYPE[format], headers: { 'Content-Disposition': `attachment; filename="${name}"`, 'X-Sbom-Id': sbom.id, 'X-Sbom-Sha256': sha256Hex(text) } };
        } catch (e) {
          exportError(e);
        }
      },
    },
    {
      method: 'GET',
      path: '/v1/sbom/repos/:targetId/cra',
      permission: 'comply.read',
      async handler(ctx) {
        // Ownership first: another workspace's target id is a 404 before any parameter is checked.
        const { target, sbom } = await load(ctx, opts);
        const party = craParty(ctx, opts);
        const facts = opts.facts ? await opts.facts(ctx.tenant, sbom) : undefined;
        const external = opts.external ? await opts.external(ctx.tenant, target.id) : null;
        // Tenant-wide finding scope: comply.read is held by tenant-wide roles only (security-admin, tenant-admin).
        const findings: Finding[] = await collectFindings(ctx.deps.findings, ctx.tenant, { kind: 'tenant' });
        try {
          const evidence = buildCraSbomEvidence({
            target,
            sbom,
            findings: findings.filter((f) => f.asset.location.targetId === target.id),
            ...party,
            asOf: ctx.now(),
            ...(facts ? { facts } : {}),
            ...(external ? { external } : {}),
          });
          return { json: evidence };
        } catch (e) {
          exportError(e);
        }
      },
    },
    {
      method: 'GET',
      path: '/v1/sbom/bundle',
      permission: 'comply.read',
      async handler(ctx) {
        const raw = ctx.url.searchParams.get('format') ?? 'cyclonedx';
        const formats = (raw === 'both' ? ['cyclonedx', 'spdx'] : raw.split(',').map((s) => s.trim()).filter(Boolean)) as SbomExportFormat[];
        if (formats.length === 0 || formats.some((f) => f !== 'cyclonedx' && f !== 'spdx')) throw new HttpError(400, 'format must be cyclonedx, spdx, both, or a comma list of them');
        const signed = boolParam(ctx, 'signed');
        if (signed && !opts.signer) throw new HttpError(501, 'SBOM signing is not configured on this API instance');
        const targets = (await opts.targets.list(ctx.tenant)).filter((t) => t.tenantId === ctx.tenant.tenantId && t.active !== false);
        if (targets.length > MAX_BUNDLE_REPOS) throw new HttpError(413, `more than ${MAX_BUNDLE_REPOS} repositories; download per repository`);
        const repos = [];
        for (const target of targets) {
          const sbom = await opts.sboms.latest(ctx.tenant, target.id);
          const usable = sbom && sbom.tenantId === ctx.tenant.tenantId && sbom.targetId === target.id ? sbom : null;
          const facts = usable && opts.facts ? await opts.facts(ctx.tenant, usable) : undefined;
          repos.push({ target, sbom: usable, ...(facts ? { facts } : {}) });
        }
        const generatedAt = ctx.now();
        try {
          const { zip, index } = await buildSbomBundle(repos, { formats, generatedAt, ...(signed ? { signer: opts.signer! } : {}) });
          const sha256 = createHash('sha256').update(zip).digest('hex');
          await ctx.audit('sbom.bundle_exported', { type: 'workspace', id: ctx.tenant.tenantId }, { repos: index.repos.length, withSbom: index.repos.filter((r) => r.status === 'ok').length, formats, signed, sha256 });
          const filename = `sbom-bundle-${generatedAt.slice(0, 10)}.zip`;
          return { bytes: zip, contentType: 'application/zip', headers: { 'Content-Disposition': `attachment; filename="${filename}"`, 'X-Sbom-Bundle-Sha256': sha256 } };
        } catch (e) {
          exportError(e);
        }
      },
    },
  ];
}
