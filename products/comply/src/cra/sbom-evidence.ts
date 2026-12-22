/**
 * The CRA technical-documentation section for one product (repository): which SBOM documents it, the
 * vulnerability status of every component (with VEX where a human or the analysis decided), and, just as visibly,
 * what is NOT known: named inventory gaps, components whose version is not exact, and packages that an SBOM found in
 * the repository (or GitHub's dependency graph) lists but our inventory does not.
 *
 * Legal context (Regulation (EU) 2024/2847): Annex I Part II point (1) requires manufacturers to identify and document
 * vulnerabilities and components, including by drawing up an SBOM in a commonly used, machine-readable format covering
 * at least the top-level dependencies; Annex VII lists the SBOM in the technical documentation (to be provided to
 * market surveillance authorities on reasoned request). Article 14 reporting applies from 11 September 2026, the
 * remaining obligations from 11 December 2027 (Article 71(2)).
 *
 * Pure and deterministic: `asOf` is supplied by the caller.
 */
import type { Finding, Sbom, Target } from '@cvecatcher/contracts';
import { sha256Hex } from '@cvecatcher/contracts';
import { cmp, productId, sortedUnique } from '../util.js';
import { AI_ASSISTED_LABEL, impactStatement, vexStatusFor, type OpenVexStatus } from '../vex/openvex.js';
import { exportCycloneDx16, gapLine, serializeSbomDocument } from '../sbom/cyclonedx-export.js';
import { buildExportModel, type ComponentFacts } from '../sbom/model.js';
import { provenanceCounts, type ComponentProvenance } from '../sbom/provenance.js';
import { exportSpdx23 } from '../sbom/spdx-export.js';
import type { CraManufacturer, CraProductInfo } from './report.js';

export const CRA_SBOM_LEGAL_BASIS =
  'Regulation (EU) 2024/2847 (Cyber Resilience Act), Annex I Part II(1) (SBOM) and Annex VII (technical documentation); obligations apply from 11 December 2027 (Art. 71(2)), Art. 14 reporting from 11 September 2026';

export interface SbomReference {
  format: 'CycloneDX 1.6' | 'SPDX 2.3';
  /** CycloneDX serialNumber or SPDX documentNamespace. */
  id: string;
  /** sha256 of the canonical JSON as served by GET /v1/sbom/repos/:targetId. */
  sha256: string;
  sbomId: string;
  sourceRevision: string;
  generatedAt: string;
}

/** Both document references of a stored SBOM (the same serialisation the API serves). */
export function sbomReferences(sbom: Sbom, target: Target, facts?: ReadonlyMap<string, ComponentFacts>): SbomReference[] {
  const cdx = exportCycloneDx16(sbom, target, facts);
  const spdx = exportSpdx23(sbom, target, facts);
  const base = { sbomId: sbom.id, sourceRevision: sbom.sourceRevision, generatedAt: sbom.generatedAt };
  return [
    { format: 'CycloneDX 1.6', id: cdx.serialNumber, sha256: sha256Hex(serializeSbomDocument(cdx)), ...base },
    { format: 'SPDX 2.3', id: spdx.documentNamespace, sha256: sha256Hex(serializeSbomDocument(spdx)), ...base },
  ];
}

/**
 * Packages that an existing SBOM (repo file, release asset, GitHub dependency graph) lists and our inventory does not.
 * Structural copy of @cvecatcher/inventory's ExistingSbomComparison summary (comply does not depend on inventory).
 */
export interface ExternalSbomEvidence {
  sources: { origin: string; locator: string; components: number }[];
  onlyInExternal: { name: string; version?: string; ecosystem?: string; purl?: string; origins: string[] }[];
}

export type ComponentVulnerabilityStatus = 'affected' | 'under_investigation' | 'not_affected' | 'fixed' | 'no_known_vulnerability' | 'version_unknown';

export interface ComponentVulnerability {
  id: string;
  aliases: string[];
  vex: OpenVexStatus;
  justification?: string;
  impact?: string;
  priorityTier: string;
  fixVersion?: string;
  aiDerived: boolean;
}

export interface CraComponentRow {
  ref: string;
  name: string;
  version: string;
  versionCertain: boolean;
  direct: boolean;
  provenance: ComponentProvenance[];
  status: ComponentVulnerabilityStatus;
  vulnerabilities: ComponentVulnerability[];
}

export interface CraUnknown {
  kind: 'inventory-gap' | 'version-unknown' | 'only-in-external-sbom';
  detail: string;
  count: number;
}

export interface CraSbomEvidenceInput {
  target: Target;
  sbom: Sbom;
  /** Findings of the tenant; only those of this target's assets are used. */
  findings: readonly Finding[];
  manufacturer: CraManufacturer;
  product: CraProductInfo;
  /** When the vulnerability status was evaluated (advisory data as of). */
  asOf: string;
  facts?: ReadonlyMap<string, ComponentFacts>;
  external?: ExternalSbomEvidence;
}

export interface CraSbomEvidence {
  kind: 'cra_sbom_evidence';
  legalBasis: string;
  manufacturer: CraManufacturer;
  product: CraProductInfo;
  asOf: string;
  sbom: SbomReference[];
  coverage: {
    components: number;
    direct: number;
    byProvenance: Record<ComponentProvenance, number>;
    exactVersions: number;
    /** true when the inventory names no gap, no version is uncertain and no external SBOM lists more. Never "complete". */
    noKnownUnknowns: boolean;
  };
  statusCounts: Record<ComponentVulnerabilityStatus, number>;
  components: CraComponentRow[];
  unknowns: CraUnknown[];
  aiDerived: boolean;
  markdown: string;
}

const STATUS_ORDER: readonly ComponentVulnerabilityStatus[] = ['affected', 'under_investigation', 'version_unknown', 'fixed', 'not_affected', 'no_known_vulnerability'];

function rowStatus(vulns: readonly ComponentVulnerability[], versionCertain: boolean): ComponentVulnerabilityStatus {
  const has = (s: OpenVexStatus) => vulns.some((v) => v.vex === s);
  if (has('affected')) return 'affected';
  if (has('under_investigation')) return 'under_investigation';
  // An uncertain version cannot be declared free of known vulnerabilities (matchers never match non-exact versions).
  if (!versionCertain) return 'version_unknown';
  if (has('fixed')) return 'fixed';
  if (has('not_affected')) return 'not_affected';
  return 'no_known_vulnerability';
}

export function buildCraSbomEvidence(input: CraSbomEvidenceInput): CraSbomEvidence {
  const { sbom, target } = input;
  const model = buildExportModel(sbom, target, input.facts);
  const byRef = new Map<string, Finding[]>();
  for (const f of input.findings) {
    if (f.asset.location.targetId !== target.id || f.tenantId !== sbom.tenantId) continue;
    const ref = productId(f.asset);
    byRef.set(ref, [...(byRef.get(ref) ?? []), f]);
  }
  let aiDerived = false;
  const components: CraComponentRow[] = model.components.map((c) => {
    const vmap = new Map<string, ComponentVulnerability>();
    for (const f of (byRef.get(c.ref) ?? []).sort((a, b) => cmp(a.id, b.id))) {
      const v: ComponentVulnerability = {
        id: f.advisoryId,
        aliases: sortedUnique(f.aliases.filter((a) => a !== f.advisoryId)),
        vex: vexStatusFor(f),
        priorityTier: f.priority.tier,
        aiDerived: f.verdict?.source === 'ai',
      };
      if (f.verdict?.justification) v.justification = f.verdict.justification;
      const impact = impactStatement(f.verdict);
      if (impact) v.impact = impact;
      if (f.fix) v.fixVersion = f.fix.targetVersion;
      aiDerived ||= v.aiDerived;
      // Several teams own the same occurrence: the worst status wins (affected over the rest).
      const prev = vmap.get(v.id);
      if (!prev || STATUS_RANK(v.vex) < STATUS_RANK(prev.vex)) vmap.set(v.id, v);
    }
    const vulnerabilities = [...vmap.values()].sort((a, b) => cmp(a.id, b.id));
    const versionCertain = c.versionStatus === 'exact';
    return {
      ref: c.ref,
      name: c.group ? `${c.group}/${c.name}` : c.name,
      version: c.version ?? c.versionBound ?? '',
      versionCertain,
      direct: c.direct,
      provenance: c.provenance,
      status: rowStatus(vulnerabilities, versionCertain),
      vulnerabilities,
    };
  });

  const unknowns: CraUnknown[] = model.gaps.map((g) => ({ kind: 'inventory-gap' as const, detail: gapLine(g), count: g.count }));
  const uncertain = components.filter((c) => !c.versionCertain);
  if (uncertain.length) {
    const names = uncertain.slice(0, 10).map((c) => `${c.name} ${c.version || '(no version)'}`);
    unknowns.push({ kind: 'version-unknown', detail: `components without an exact version, not checked against advisories: ${names.join(', ')}${uncertain.length > 10 ? ', ...' : ''}`, count: uncertain.length });
  }
  for (const p of [...(input.external?.onlyInExternal ?? [])].sort((a, b) => cmp(a.purl ?? a.name, b.purl ?? b.name))) {
    unknowns.push({
      kind: 'only-in-external-sbom',
      detail: `${p.purl ?? `${p.ecosystem ? `${p.ecosystem}:` : ''}${p.name}${p.version ? `@${p.version}` : ''}`} listed by ${sortedUnique(p.origins).join(', ')} but not found by our inventory`,
      count: 1,
    });
  }

  const statusCounts = Object.fromEntries(STATUS_ORDER.map((s) => [s, 0])) as Record<ComponentVulnerabilityStatus, number>;
  for (const c of components) statusCounts[c.status]++;
  const evidence: Omit<CraSbomEvidence, 'markdown'> = {
    kind: 'cra_sbom_evidence',
    legalBasis: CRA_SBOM_LEGAL_BASIS,
    manufacturer: input.manufacturer,
    product: input.product,
    asOf: input.asOf,
    sbom: sbomReferences(sbom, target, input.facts),
    coverage: {
      components: components.length,
      direct: components.filter((c) => c.direct).length,
      byProvenance: provenanceCounts(sbom.components),
      exactVersions: components.length - uncertain.length,
      noKnownUnknowns: unknowns.length === 0,
    },
    statusCounts,
    components,
    unknowns,
    aiDerived,
  };
  return { ...evidence, markdown: renderCraSbomEvidence(evidence) };
}

function STATUS_RANK(s: OpenVexStatus): number {
  return ['affected', 'under_investigation', 'fixed', 'not_affected'].indexOf(s);
}

const STATUS_TEXT: Record<ComponentVulnerabilityStatus, string> = {
  affected: 'affected',
  under_investigation: 'under investigation',
  version_unknown: 'version unknown (not checked)',
  fixed: 'fixed',
  not_affected: 'not affected (VEX)',
  no_known_vulnerability: 'no known vulnerability',
};

export function renderCraSbomEvidence(e: Omit<CraSbomEvidence, 'markdown'>): string {
  const p = e.coverage.byProvenance;
  const lines = [
    `# Software bill of materials and vulnerability status: ${e.product.name}${e.product.version ? ` ${e.product.version}` : ''}`,
    '',
    `> DRAFT generated by cvecatcher Comply for the technical documentation. Legal basis: ${e.legalBasis}.`,
  ];
  if (e.aiDerived) lines.push(`> ${AI_ASSISTED_LABEL}: some not-affected or impact statements are AI-derived and must be verified by a human.`);
  lines.push(
    '',
    `- Manufacturer: ${e.manufacturer.name} (contact: ${e.manufacturer.contactPoint})`,
    `- Vulnerability status as of: ${e.asOf}`,
    '',
    '## SBOM reference',
    '',
    '| Format | Document id | sha256 | Revision | Generated |',
    '|---|---|---|---|---|',
    ...e.sbom.map((s) => `| ${s.format} | ${s.id} | ${s.sha256} | ${s.sourceRevision} | ${s.generatedAt} |`),
    '',
    '## Coverage',
    '',
    `- Components: ${e.coverage.components} (${e.coverage.direct} direct), exact versions: ${e.coverage.exactVersions}`,
    `- How they were found: lockfile ${p.lockfile}, manifest ${p.manifest}, resolved ${p.resolved}, estimated ${p.estimated}, fingerprint ${p.fingerprint}, OS package database ${p['package-db']}`,
    `- ${e.coverage.noKnownUnknowns ? 'No known unknowns: the inventory names no gap. This is not a claim of completeness.' : `Known unknowns: ${e.unknowns.length} (listed below). The SBOM is incomplete where they apply.`}`,
    '',
    '## Vulnerability status per component',
    '',
    ...STATUS_ORDER.map((s) => `- ${STATUS_TEXT[s]}: ${e.statusCounts[s]}`),
    '',
  );
  const listed = e.components.filter((c) => c.status !== 'no_known_vulnerability');
  if (listed.length) {
    lines.push('| Component | Version | Status | Vulnerabilities (VEX) |', '|---|---|---|---|');
    for (const c of [...listed].sort((a, b) => STATUS_ORDER.indexOf(a.status) - STATUS_ORDER.indexOf(b.status) || cmp(a.ref, b.ref))) {
      const vulns = c.vulnerabilities.map((v) => `${v.id}: ${v.vex}${v.justification ? ` (${v.justification})` : ''}${v.fixVersion ? `, fix ${v.fixVersion}` : ''}${v.aiDerived ? ' [AI]' : ''}`).join('; ');
      lines.push(`| ${c.name} | ${c.version || '-'}${c.versionCertain ? '' : ' (uncertain)'} | ${STATUS_TEXT[c.status]} | ${vulns || '-'} |`);
    }
    lines.push('');
  }
  lines.push(`Components with no known vulnerability (${e.statusCounts.no_known_vulnerability}) are listed in the SBOM documents above.`, '', '## What is not known', '');
  if (e.unknowns.length === 0) lines.push('- (none named)');
  for (const u of e.unknowns) lines.push(`- [${u.kind}] ${u.detail}`);
  lines.push('');
  return lines.join('\n');
}
