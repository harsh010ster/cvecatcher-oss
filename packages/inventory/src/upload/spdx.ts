/**
 * SPDX 2.3 JSON -> the CycloneDX input shape (CdxBom), so uploaded SPDX documents go through the same
 * cycloneDxToSbom mapping (purl normalisation, direct flags, version status, asset ids) as every other SBOM.
 * Pure and deterministic. Only the fields below are read; anything else in the document (file lists, checksums,
 * licences, annotations) is ignored and never stored.
 */
import type { CdxBom, CdxComponent, CdxProperty, CdxTool } from '../cyclonedx.js';
import { cmp } from '../cyclonedx.js';

export interface SpdxExternalRef {
  referenceCategory?: string;
  referenceType?: string;
  referenceLocator?: string;
}
export interface SpdxPackage {
  SPDXID?: string;
  name?: string;
  versionInfo?: string;
  supplier?: string;
  externalRefs?: SpdxExternalRef[];
  primaryPackagePurpose?: string;
  /** syft: "acquired package info from installed node module manifest file: /package-lock.json". */
  sourceInfo?: string;
}
export interface SpdxRelationship {
  spdxElementId?: string;
  relationshipType?: string;
  relatedSpdxElement?: string;
}
export interface SpdxDocument {
  spdxVersion?: string;
  SPDXID?: string;
  name?: string;
  creationInfo?: { creators?: string[]; created?: string };
  documentDescribes?: string[];
  packages?: SpdxPackage[];
  relationships?: SpdxRelationship[];
}

/** "X_DEPENDENCY_OF": the related element depends on X (SPDX 2.3 section 11). */
const REVERSE_DEP = /^(DEPENDENCY|DEV_DEPENDENCY|OPTIONAL_DEPENDENCY|BUILD_DEPENDENCY|TEST_DEPENDENCY|RUNTIME_DEPENDENCY|PROVIDED_DEPENDENCY)_OF$/;
/** Edges that only exist for development (tests, builds of the package itself). */
const DEV_ONLY = new Set(['DEV_DEPENDENCY_OF', 'TEST_DEPENDENCY_OF', 'BUILD_DEPENDENCY_OF']);

/** "Tool: syft-1.18.1" -> { name: "syft", version: "1.18.1" }. Organisation / Person creators are never read. */
export function spdxTools(creators: readonly unknown[] | undefined): CdxTool[] {
  const out: CdxTool[] = [];
  for (const c of creators ?? []) {
    if (typeof c !== 'string') continue;
    const m = /^Tool:\s*(.+?)\s*$/.exec(c);
    if (!m) continue;
    const v = /^(.*?)[-@ ]v?(\d[\w.+-]*)$/.exec(m[1]!);
    out.push(v ? { name: v[1]!, version: v[2]! } : { name: m[1]! });
  }
  return out;
}

/** Manifest paths named in a package's sourceInfo (syft writes "... file: /a/package-lock.json, /b/package-lock.json"). */
function sourceInfoPaths(info: string | undefined): string[] {
  if (!info) return [];
  const m = /\bfiles?:\s*(.+)$/i.exec(info);
  if (!m) return [];
  return m[1]!.split(/,\s*/).map((s) => s.trim()).filter(Boolean);
}

function ref(p: SpdxPackage, type: string): string | undefined {
  return p.externalRefs?.find((r) => r?.referenceType === type && typeof r.referenceLocator === 'string' && r.referenceLocator)?.referenceLocator;
}

/**
 * Maps an SPDX 2.3 document to CdxBom:
 * - packages described by the document (documentDescribes / DESCRIBES / DESCRIBED_BY) become metadata.component (the
 *   project, never an asset); every other package with a purl or cpe23Type becomes a component;
 * - DEPENDS_ON and *_DEPENDENCY_OF relationships become the dependency graph (CONTAINS is not a dependency);
 * - a package reached only through DEV/TEST/BUILD_DEPENDENCY_OF edges is marked development;
 * - sourceInfo file paths become SrcFile properties (manifest paths).
 */
export function spdxToCycloneDx(doc: SpdxDocument): CdxBom {
  const docId = doc.SPDXID ?? 'SPDXRef-DOCUMENT';
  const packages = (Array.isArray(doc.packages) ? doc.packages : []).filter((p): p is SpdxPackage => !!p && typeof p === 'object' && typeof p.SPDXID === 'string');
  const rels = (Array.isArray(doc.relationships) ? doc.relationships : []).filter(
    (r): r is Required<SpdxRelationship> => !!r && typeof r.spdxElementId === 'string' && typeof r.relationshipType === 'string' && typeof r.relatedSpdxElement === 'string',
  );

  const roots = new Set<string>((Array.isArray(doc.documentDescribes) ? doc.documentDescribes : []).filter((x): x is string => typeof x === 'string'));
  for (const r of rels) {
    if (r.relationshipType === 'DESCRIBES' && r.spdxElementId === docId) roots.add(r.relatedSpdxElement);
    if (r.relationshipType === 'DESCRIBED_BY' && r.relatedSpdxElement === docId) roots.add(r.spdxElementId);
  }

  const edges = new Map<string, Set<string>>();
  const runtimeIn = new Set<string>();
  const devIn = new Set<string>();
  const addEdge = (from: string, to: string, dev: boolean) => {
    if (!edges.has(from)) edges.set(from, new Set());
    edges.get(from)!.add(to);
    (dev ? devIn : runtimeIn).add(to);
  };
  for (const r of rels) {
    if (r.relationshipType === 'DEPENDS_ON') addEdge(r.spdxElementId, r.relatedSpdxElement, false);
    else if (REVERSE_DEP.test(r.relationshipType)) addEdge(r.relatedSpdxElement, r.spdxElementId, DEV_ONLY.has(r.relationshipType));
  }

  const toComponent = (p: SpdxPackage): CdxComponent => {
    const c: CdxComponent = { 'bom-ref': p.SPDXID! };
    if (p.name) c.name = p.name;
    if (p.versionInfo && p.versionInfo !== 'NOASSERTION' && p.versionInfo !== 'NONE') c.version = p.versionInfo;
    const purl = ref(p, 'purl');
    const cpe = ref(p, 'cpe23Type');
    if (purl) c.purl = purl;
    if (cpe) c.cpe = cpe;
    c.type = p.primaryPackagePurpose === 'CONTAINER' ? 'container' : p.primaryPackagePurpose === 'APPLICATION' ? 'application' : 'library';
    const props: CdxProperty[] = sourceInfoPaths(p.sourceInfo).map((v) => ({ name: 'SrcFile', value: v }));
    if (devIn.has(p.SPDXID!) && !runtimeIn.has(p.SPDXID!)) props.push({ name: 'cdx:npm:package:development', value: 'true' });
    if (props.length) c.properties = props;
    return c;
  };

  const sorted = [...packages].sort((a, b) => cmp(a.SPDXID!, b.SPDXID!));
  const rootPkgs = sorted.filter((p) => roots.has(p.SPDXID!));
  const components = sorted.filter((p) => !roots.has(p.SPDXID!)).map(toComponent);
  const rootComponent: CdxComponent | undefined = rootPkgs.length
    ? { ...toComponent(rootPkgs[0]!), ...(rootPkgs.length > 1 ? { components: rootPkgs.slice(1).map(toComponent) } : {}) }
    : undefined;

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    metadata: {
      ...(doc.creationInfo?.created ? { timestamp: doc.creationInfo.created } : {}),
      tools: { components: spdxTools(doc.creationInfo?.creators) },
      ...(rootComponent ? { component: rootComponent } : {}),
    },
    components,
    dependencies: [...edges.entries()].sort(([a], [b]) => cmp(a, b)).map(([refId, to]) => ({ ref: refId, dependsOn: [...to].sort(cmp) })),
  };
}
