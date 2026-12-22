/**
 * Our inventory -> CycloneDX 1.6 JSON (validated against bom-1.6.schema.json in tests).
 *
 * Conventions (all read back by @cvecatcher/inventory's CycloneDX mapping, so an exported SBOM re-ingests to the same
 * component set):
 *   - bom-ref = purl (as stored), else CPE; the root is metadata.component with bom-ref `cvecatcher:target:<id>`;
 *   - one `SrcFile` property per manifest path (cdxgen's convention);
 *   - `cvecatcher:provenance` (one per label, best first), `cvecatcher:direct`, and for non-exact versions
 *     `cvecatcher:versionStatus` + `cvecatcher:versionBound` (the purl then carries no version);
 *   - `compositions`: `incomplete` when the inventory names gaps, otherwise `unknown` (we never claim `complete`);
 *     each gap is a `cvecatcher:gap` metadata property.
 */
import type { Sbom, Target } from '@cvecatcher/contracts';
import { canonicalJson } from '@cvecatcher/contracts';
import { deterministicUuid } from '../util.js';
import { TOOL } from '../vex/cyclonedx.js';
import { buildExportModel, type ComponentFacts, type ExportComponent, type ExportModel, type HashAlgorithm } from './model.js';

export interface Cdx16Property {
  name: string;
  value: string;
}
export type Cdx16License = { expression: string };
export interface Cdx16Component {
  type: 'application' | 'library' | 'container';
  'bom-ref': string;
  name: string;
  group?: string;
  version?: string;
  supplier?: { name: string };
  scope?: 'required' | 'optional' | 'excluded';
  hashes?: { alg: HashAlgorithm; content: string }[];
  licenses?: Cdx16License[];
  purl?: string;
  cpe?: string;
  properties?: Cdx16Property[];
}
export interface Cdx16Document {
  bomFormat: 'CycloneDX';
  specVersion: '1.6';
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    lifecycles: { phase: 'pre-build' | 'post-build' }[];
    tools: { components: { type: 'application'; name: string; version: string }[] };
    component: Cdx16Component;
    properties: Cdx16Property[];
  };
  components: Cdx16Component[];
  dependencies: { ref: string; dependsOn: string[] }[];
  compositions: { aggregate: 'incomplete' | 'unknown'; assemblies: string[]; dependencies: string[] }[];
}

/** Stable serial number of a stored SBOM's export (same SBOM -> same serial, so re-downloads are identical). */
export function exportSerialNumber(sbom: Pick<Sbom, 'tenantId' | 'id'>): string {
  return `urn:uuid:${deterministicUuid(`sbom-export|${sbom.tenantId}|${sbom.id}`)}`;
}

/** Several declared licences are combined with AND (all of them apply); compound expressions are parenthesised. */
export function licenseExpression(licenses: readonly string[]): string | undefined {
  if (licenses.length === 0) return undefined;
  if (licenses.length === 1) return licenses[0];
  return licenses.map((l) => (/\s/.test(l.trim()) ? `(${l.trim()})` : l.trim())).join(' AND ');
}

function cdxScope(s: ExportComponent['scope']): Cdx16Component['scope'] | undefined {
  if (s === 'development' || s === 'build') return 'excluded';
  if (s === 'optional') return 'optional';
  if (s === 'runtime') return 'required';
  return undefined;
}

function toComponent(c: ExportComponent): Cdx16Component {
  const out: Cdx16Component = { type: c.kind === 'container' ? 'container' : 'library', 'bom-ref': c.ref, name: c.name };
  if (c.group) out.group = c.group;
  if (c.version) out.version = c.version;
  if (c.supplier) out.supplier = { name: c.supplier };
  const scope = cdxScope(c.scope);
  if (scope) out.scope = scope;
  if (c.hashes.length) out.hashes = c.hashes;
  const expr = licenseExpression(c.licenses);
  if (expr) out.licenses = [{ expression: expr }];
  if (c.purl) out.purl = c.purl;
  if (c.cpe) out.cpe = c.cpe;
  const props: Cdx16Property[] = [
    { name: 'cvecatcher:direct', value: String(c.direct) },
    ...c.provenance.map((value) => ({ name: 'cvecatcher:provenance', value })),
  ];
  if (c.versionStatus !== 'exact') {
    props.push({ name: 'cvecatcher:versionStatus', value: c.versionStatus });
    if (c.versionBound) props.push({ name: 'cvecatcher:versionBound', value: c.versionBound });
  }
  for (const p of c.manifestPaths) props.push({ name: 'SrcFile', value: p });
  out.properties = props;
  return out;
}

export function gapLine(g: ExportModel['gaps'][number]): string {
  return `${g.kind}${g.path ? ` ${g.path}` : ''}: ${g.detail}${g.count > 1 ? ` (${g.count})` : ''}`;
}

export function modelToCycloneDx16(m: ExportModel): Cdx16Document {
  const tools = [
    { type: 'application' as const, name: TOOL.name, version: TOOL.version },
    { type: 'application' as const, name: m.generator.name, version: m.generator.version },
  ];
  const root: Cdx16Component = {
    type: m.target.kind === 'image' ? 'container' : 'application',
    'bom-ref': m.rootRef,
    name: m.target.ref,
    version: m.sourceRevision,
  };
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: exportSerialNumber({ tenantId: m.tenantId, id: m.sbomId }),
    version: 1,
    metadata: {
      timestamp: m.generatedAt,
      lifecycles: [{ phase: m.target.kind === 'image' ? 'post-build' : 'pre-build' }],
      tools: { components: tools },
      component: root,
      properties: [
        { name: 'cvecatcher:sbomId', value: m.sbomId },
        { name: 'cvecatcher:sourceRevision', value: m.sourceRevision },
        ...m.gaps.map((g) => ({ name: 'cvecatcher:gap', value: gapLine(g) })),
      ],
    },
    components: m.components.map(toComponent),
    dependencies: m.dependencies,
    compositions: [{ aggregate: m.gaps.length ? 'incomplete' : 'unknown', assemblies: [m.rootRef], dependencies: [m.rootRef] }],
  };
}

/** Sbom -> CycloneDX 1.6 JSON object. Pure and deterministic. */
export function exportCycloneDx16(sbom: Sbom, target: Target, facts?: ReadonlyMap<string, ComponentFacts>): Cdx16Document {
  return modelToCycloneDx16(buildExportModel(sbom, target, facts));
}

/** Canonical (sorted-key) JSON: byte-identical for identical input, so its sha256 is a stable reference. */
export function serializeSbomDocument(doc: unknown): string {
  return canonicalJson(doc);
}
