import {
  assessCraReport,
  AttestationError,
  buildSbomAttestation,
  CraInputError,
  exportAuditJsonl,
  exportCycloneDxVex,
  OpenVexBuilder,
  serializeAttestation,
  serializeCycloneDx,
  serializeOpenVex,
  type CraManufacturer,
  type CraProductInfo,
} from '@cvecatcher/comply';
import { collectFindings } from '../findings-query.js';
import { HttpError, isoParam, listParam } from '../http.js';
import type { RequestContext, Route } from '../router.js';
import { visibleFinding } from './findings.js';

function need<T>(v: T | undefined, what: string): T {
  if (v === undefined) throw new HttpError(501, `${what} is not configured on this API instance`);
  return v;
}

function craParty(ctx: RequestContext): { manufacturer: CraManufacturer; product: CraProductInfo } {
  const q = ctx.url.searchParams;
  const d = ctx.deps.craDefaults ?? {};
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
  return {
    manufacturer: manufacturer as CraManufacturer,
    product: { ...d.product, name: productName, ...(productVersion ? { version: productVersion } : {}) },
  };
}

export const complyRoutes: Route[] = [
  {
    method: 'GET',
    path: '/v1/comply/vex',
    permission: 'comply.read',
    async handler(ctx) {
      const format = ctx.url.searchParams.get('format') ?? 'openvex';
      if (format !== 'openvex' && format !== 'cyclonedx') throw new HttpError(400, 'format must be openvex or cyclonedx');
      const findings = await collectFindings(ctx.deps.findings, ctx.tenant, { kind: 'tenant' });
      const timestamp = ctx.now();
      const docId = `urn:cvecatcher:vex:${encodeURIComponent(ctx.tenant.tenantId)}:${timestamp}`;
      if (format === 'cyclonedx') {
        return { text: serializeCycloneDx(exportCycloneDxVex(findings, { timestamp, docId })), contentType: 'application/vnd.cyclonedx+json' };
      }
      const doc = new OpenVexBuilder().build(findings, { author: ctx.deps.vexAuthor ?? ctx.deps.tenantName, timestamp, docId });
      return { text: serializeOpenVex(doc), contentType: 'application/json' };
    },
  },
  {
    method: 'GET',
    path: '/v1/comply/sbom-attestation',
    permission: 'comply.read',
    async handler(ctx) {
      const targetId = ctx.url.searchParams.get('targetId');
      const sbomId = ctx.url.searchParams.get('sbomId');
      if (!targetId && !sbomId) throw new HttpError(400, 'targetId or sbomId is required');
      const sboms = need(ctx.deps.sboms, 'SBOM store');
      const targets = need(ctx.deps.targets, 'target store');
      const sbom = sbomId ? await sboms.get(ctx.tenant, sbomId) : await sboms.latest(ctx.tenant, targetId!);
      if (!sbom || (targetId && sbom.targetId !== targetId)) throw new HttpError(404, 'SBOM not found');
      const target = await targets.get(ctx.tenant, sbom.targetId);
      if (!target) throw new HttpError(404, 'target not found');
      try {
        return { text: serializeAttestation(buildSbomAttestation(sbom, target)), contentType: 'application/vnd.in-toto+json' };
      } catch (e) {
        if (e instanceof AttestationError) throw new HttpError(422, e.message);
        throw e;
      }
    },
  },
  {
    method: 'GET',
    path: '/v1/comply/cra',
    permission: 'comply.read',
    async handler(ctx) {
      const findingId = ctx.url.searchParams.get('findingId');
      if (!findingId) throw new HttpError(400, 'findingId is required');
      const finding = await visibleFinding(ctx, findingId);
      const advisory = await need(ctx.deps.advisories, 'advisory store').get(finding.advisoryId);
      if (!advisory) throw new HttpError(404, 'advisory not found');
      const awareRaw = ctx.url.searchParams.get('awareAt');
      const awareAt = awareRaw ? isoParam(awareRaw, 'awareAt') : finding.createdAt;
      const evidence = ctx.url.searchParams.get('exploitationEvidence');
      try {
        const assessment = assessCraReport({
          finding,
          advisory,
          ...craParty(ctx),
          awareAt,
          memberStates: listParam(ctx.url, 'memberStates'),
          ...(evidence ? { exploitationEvidence: evidence } : {}),
        });
        return { json: assessment };
      } catch (e) {
        if (e instanceof CraInputError) throw new HttpError(400, e.message);
        throw e;
      }
    },
  },
  {
    method: 'GET',
    path: '/v1/comply/audit-export',
    permission: 'audit.export',
    async handler(ctx) {
      const { jsonl, summary } = await exportAuditJsonl(ctx.deps.audit, ctx.tenant.tenantId, { logger: ctx.logger });
      // Reading the whole audit trail is itself recorded (after the export, so the file stays self-consistent).
      await ctx.audit('audit.exported', { type: 'audit-log', id: ctx.tenant.tenantId }, { count: summary.count, headHash: summary.headHash, fileSha256: summary.fileSha256 });
      return {
        text: jsonl,
        contentType: 'application/x-ndjson',
        headers: {
          'Content-Disposition': 'attachment; filename="audit.jsonl"',
          'X-Audit-Head-Hash': summary.headHash,
          'X-Audit-File-Sha256': summary.fileSha256,
          'X-Audit-Chain-Ok': String(summary.chain.ok && summary.storeVerify.ok),
        },
      };
    },
  },
];
