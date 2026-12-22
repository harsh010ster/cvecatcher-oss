import type { Asset, Finding, VexJustification } from '@cvecatcher/contracts';
import { canonicalJson } from '@cvecatcher/contracts';
import { cmp, deterministicUuid, productId, sortedUnique } from '../util.js';
import { AI_ASSISTED_LABEL, impactStatement, vexStatusFor } from './openvex.js';

/** Subset of the CycloneDX 1.6 JSON schema that comply emits. */
export type CdxAnalysisState = 'resolved' | 'resolved_with_pedigree' | 'exploitable' | 'in_triage' | 'false_positive' | 'not_affected';
export type CdxJustification =
  | 'code_not_present'
  | 'code_not_reachable'
  | 'requires_configuration'
  | 'requires_dependency'
  | 'requires_environment'
  | 'protected_by_compiler'
  | 'protected_at_runtime'
  | 'protected_at_perimeter'
  | 'protected_by_mitigating_control';
export type CdxResponse = 'can_not_fix' | 'will_not_fix' | 'update' | 'rollback' | 'workaround_available';

export interface CdxProperty {
  name: string;
  value: string;
}

export interface CdxComponent {
  type: 'application' | 'library' | 'container' | 'device' | 'platform' | 'framework';
  'bom-ref': string;
  name: string;
  version?: string;
  purl?: string;
  cpe?: string;
  publisher?: string;
  properties?: CdxProperty[];
}

export interface CdxVulnerability {
  'bom-ref': string;
  id: string;
  source?: { name: string; url?: string };
  references?: { id: string; source: { name: string; url?: string } }[];
  analysis: {
    state: CdxAnalysisState;
    justification?: CdxJustification;
    response?: CdxResponse[];
    detail?: string;
    firstIssued: string;
    lastUpdated: string;
  };
  affects: { ref: string }[];
  properties?: CdxProperty[];
}

export interface CdxBom {
  bomFormat: 'CycloneDX';
  specVersion: '1.6';
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    tools: { components: { type: 'application'; name: string; version: string }[] };
    component?: CdxComponent;
  };
  components?: CdxComponent[];
  vulnerabilities?: CdxVulnerability[];
}

export const TOOL = { type: 'application' as const, name: 'cvecatcher-comply', version: '0.1.0' };

/**
 * OpenVEX justification -> CycloneDX impact-analysis justification.
 * There is no 1:1 mapping; see README "Design decisions" for the rationale of each row.
 */
export const JUSTIFICATION_MAP: Readonly<Record<VexJustification, CdxJustification>> = {
  component_not_present: 'code_not_present',
  vulnerable_code_not_present: 'code_not_present',
  vulnerable_code_not_in_execute_path: 'code_not_reachable',
  vulnerable_code_cannot_be_controlled_by_adversary: 'requires_environment',
  inline_mitigations_already_exist: 'protected_by_mitigating_control',
};

export function cdxComponentType(asset: Asset): CdxComponent['type'] {
  switch (asset.kind) {
    case 'package':
      return 'library';
    case 'image':
      return 'container';
    case 'saas':
      return 'application';
    case 'endpoint':
    case 'appliance':
      return 'device';
  }
}

export function assetToComponent(asset: Asset): CdxComponent {
  const c: CdxComponent = { type: cdxComponentType(asset), 'bom-ref': productId(asset), name: asset.name };
  if (asset.version) c.version = asset.version;
  if (asset.purl) c.purl = asset.purl;
  if (asset.cpe) c.cpe = asset.cpe;
  if (asset.vendor) c.publisher = asset.vendor;
  const props: CdxProperty[] = [{ name: 'cvecatcher:direct', value: String(asset.location.direct) }];
  if (asset.location.manifestPath) props.push({ name: 'cvecatcher:manifestPath', value: asset.location.manifestPath });
  c.properties = props;
  return c;
}

function advisorySource(id: string): { name: string; url?: string } | undefined {
  if (id.startsWith('CVE-')) return { name: 'NVD', url: `https://nvd.nist.gov/vuln/detail/${id}` };
  if (id.startsWith('GHSA-')) return { name: 'GitHub', url: `https://github.com/advisories/${id}` };
  if (/^[A-Z]+-/.test(id)) return { name: 'OSV', url: `https://osv.dev/vulnerability/${id}` };
  return undefined;
}

function analysisState(f: Finding): CdxAnalysisState {
  switch (vexStatusFor(f)) {
    case 'not_affected':
      return 'not_affected';
    case 'fixed':
      return 'resolved';
    case 'under_investigation':
      return 'in_triage';
    case 'affected':
      return 'exploitable';
  }
}

function vulnerabilityFor(f: Finding): CdxVulnerability {
  const ref = productId(f.asset);
  const state = analysisState(f);
  const v: CdxVulnerability = {
    'bom-ref': `vuln:${f.advisoryId}|${ref}`,
    id: f.advisoryId,
    analysis: { state, firstIssued: f.createdAt, lastUpdated: f.updatedAt },
    affects: [{ ref }],
  };
  const src = advisorySource(f.advisoryId);
  if (src) v.source = src;
  const aliases = sortedUnique(f.aliases.filter((a) => a !== f.advisoryId));
  if (aliases.length) v.references = aliases.map((id) => ({ id, source: advisorySource(id) ?? { name: 'alias' } }));
  if (state === 'not_affected' && f.verdict?.justification) v.analysis.justification = JUSTIFICATION_MAP[f.verdict.justification];
  if (state === 'exploitable' && f.fix) v.analysis.response = ['update'];
  const detail = impactStatement(f.verdict);
  if (detail) v.analysis.detail = detail;
  const props: CdxProperty[] = [{ name: 'cvecatcher:priorityTier', value: f.priority.tier }];
  if (f.verdict) props.push({ name: 'cvecatcher:verdictSource', value: f.verdict.source });
  if (f.verdict?.source === 'ai') props.push({ name: 'cvecatcher:aiDerived', value: AI_ASSISTED_LABEL });
  v.properties = props.sort((a, b) => cmp(a.name, b.name));
  return v;
}

/**
 * CycloneDX 1.6 "BOM with embedded VEX": the affected components plus one vulnerability entry per
 * (advisory, product) with its impact analysis. Pure and deterministic.
 */
export function exportCycloneDxVex(findings: Finding[], meta: { timestamp: string; docId: string }): CdxBom {
  const components = new Map<string, CdxComponent>();
  const vulns = new Map<string, CdxVulnerability>();
  for (const f of [...findings].sort((a, b) => cmp(a.id, b.id))) {
    const c = assetToComponent(f.asset);
    if (!components.has(c['bom-ref'])) components.set(c['bom-ref'], c);
    const v = vulnerabilityFor(f);
    const prev = vulns.get(v['bom-ref']);
    // Same advisory+product owned by several teams: keep the most recently updated analysis.
    if (!prev || cmp(prev.analysis.lastUpdated, v.analysis.lastUpdated) < 0) vulns.set(v['bom-ref'], v);
  }
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${deterministicUuid(`cdx-vex|${meta.docId}`)}`,
    version: 1,
    metadata: { timestamp: meta.timestamp, tools: { components: [TOOL] } },
    components: [...components.values()].sort((a, b) => cmp(a['bom-ref'], b['bom-ref'])),
    vulnerabilities: [...vulns.values()].sort((a, b) => cmp(a['bom-ref'], b['bom-ref'])),
  };
}

export function serializeCycloneDx(bom: CdxBom): string {
  return canonicalJson(bom);
}
