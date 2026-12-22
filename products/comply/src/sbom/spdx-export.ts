/**
 * Our inventory -> SPDX 2.3 JSON (validated against the official spdx-schema.json in tests).
 *
 * SPDX 3.0: no maintained JavaScript serializer exists without a new heavy dependency (the reference tooling is
 * spdx-tools (Python) and tools-java; the JSON-LD model needs a context processor), so 3.0 is not emitted yet.
 *
 * Mapping (read back by @cvecatcher/inventory's spdxToCycloneDx, so an export re-ingests to the same component set):
 *   - the document DESCRIBES a root package (the repository at its revision);
 *   - every component is a package with purl (PACKAGE-MANAGER) / CPE (SECURITY) external refs, `filesAnalyzed: false`,
 *     `downloadLocation: NOASSERTION` (we never claim where a package was downloaded from);
 *   - graph: DEPENDS_ON, except development-only components, which are `DEV_DEPENDENCY_OF` their parent;
 *   - manifest paths in `sourceInfo` ("manifest files: a, b"), provenance labels and version certainty in `comment`;
 *   - named gaps in the document `comment`.
 */
import type { Sbom, Target } from '@cvecatcher/contracts';
import { sha256Hex } from '@cvecatcher/contracts';
import { cmp, deterministicUuid } from '../util.js';
import { TOOL } from '../vex/cyclonedx.js';
import { gapLine, licenseExpression } from './cyclonedx-export.js';
import { buildExportModel, type ComponentFacts, type ExportComponent, type ExportModel, type HashAlgorithm } from './model.js';

export interface Spdx23Package {
  SPDXID: string;
  name: string;
  versionInfo?: string;
  supplier?: string;
  downloadLocation: 'NOASSERTION';
  filesAnalyzed: false;
  primaryPackagePurpose?: 'APPLICATION' | 'CONTAINER' | 'LIBRARY' | 'OPERATING-SYSTEM';
  checksums?: { algorithm: string; checksumValue: string }[];
  licenseConcluded: string;
  licenseDeclared: string;
  copyrightText: 'NOASSERTION';
  externalRefs?: { referenceCategory: 'PACKAGE-MANAGER' | 'SECURITY'; referenceType: string; referenceLocator: string }[];
  sourceInfo?: string;
  comment?: string;
}
export interface Spdx23Document {
  spdxVersion: 'SPDX-2.3';
  dataLicense: 'CC0-1.0';
  SPDXID: 'SPDXRef-DOCUMENT';
  name: string;
  documentNamespace: string;
  comment?: string;
  creationInfo: { created: string; creators: string[]; comment?: string };
  documentDescribes: string[];
  packages: Spdx23Package[];
  relationships: { spdxElementId: string; relationshipType: string; relatedSpdxElement: string }[];
}

const SPDX_ALG: Readonly<Record<HashAlgorithm, string>> = {
  MD5: 'MD5',
  'SHA-1': 'SHA1',
  'SHA-256': 'SHA256',
  'SHA-384': 'SHA384',
  'SHA-512': 'SHA512',
  'SHA3-256': 'SHA3-256',
  'SHA3-512': 'SHA3-512',
};

export const SPDX_ROOT_ID = 'SPDXRef-Root';

/** SPDXID of a component: stable over exports (hash of the ref), valid per the schema pattern. */
export function spdxIdOf(ref: string): string {
  return `SPDXRef-Package-${sha256Hex(ref).slice(0, 20)}`;
}

/** SPDX creators must be "Tool: name-version" without spaces in the tool part. */
function toolCreator(name: string, version: string): string {
  return `Tool: ${name.replace(/\s+/g, '_')}-${version.replace(/\s+/g, '_')}`;
}

function toPackage(c: ExportComponent): Spdx23Package {
  const p: Spdx23Package = {
    SPDXID: spdxIdOf(c.ref),
    name: c.group ? `${c.group}/${c.name}` : c.name,
    downloadLocation: 'NOASSERTION',
    filesAnalyzed: false,
    primaryPackagePurpose: c.kind === 'container' ? 'CONTAINER' : c.kind === 'os-package' ? 'OPERATING-SYSTEM' : 'LIBRARY',
    licenseConcluded: 'NOASSERTION',
    licenseDeclared: licenseExpression(c.licenses) ?? 'NOASSERTION',
    copyrightText: 'NOASSERTION',
  };
  if (c.version) p.versionInfo = c.version;
  p.supplier = c.supplier ? `Organization: ${c.supplier.replace(/[\r\n]+/g, ' ')}` : 'NOASSERTION';
  if (c.hashes.length) p.checksums = c.hashes.map((h) => ({ algorithm: SPDX_ALG[h.alg], checksumValue: h.content }));
  const refs: NonNullable<Spdx23Package['externalRefs']> = [];
  if (c.purl) refs.push({ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: c.purl });
  if (c.cpe) refs.push({ referenceCategory: 'SECURITY', referenceType: c.cpe.startsWith('cpe:2.3:') ? 'cpe23Type' : 'cpe22Type', referenceLocator: c.cpe });
  if (refs.length) p.externalRefs = refs;
  if (c.manifestPaths.length) p.sourceInfo = `manifest files: ${c.manifestPaths.join(', ')}`;
  const notes = [`cvecatcher:provenance=${c.provenance.join(',')}`, `cvecatcher:direct=${c.direct}`];
  if (c.versionStatus !== 'exact') notes.push(`cvecatcher:versionStatus=${c.versionStatus}`, ...(c.versionBound ? [`cvecatcher:versionBound=${c.versionBound}`] : []));
  if (c.scope) notes.push(`cvecatcher:scope=${c.scope}`);
  p.comment = notes.join('; ');
  return p;
}

export function modelToSpdx23(m: ExportModel): Spdx23Document {
  const uuid = deterministicUuid(`spdx-export|${m.tenantId}|${m.sbomId}`);
  const root: Spdx23Package = {
    SPDXID: SPDX_ROOT_ID,
    name: m.target.ref,
    versionInfo: m.sourceRevision,
    supplier: 'NOASSERTION',
    downloadLocation: 'NOASSERTION',
    filesAnalyzed: false,
    primaryPackagePurpose: m.target.kind === 'image' ? 'CONTAINER' : 'APPLICATION',
    licenseConcluded: 'NOASSERTION',
    licenseDeclared: 'NOASSERTION',
    copyrightText: 'NOASSERTION',
    comment: `cvecatcher:sbomId=${m.sbomId}`,
  };
  const byRef = new Map(m.components.map((c) => [c.ref, c]));
  const idOf = (ref: string) => (ref === m.rootRef ? SPDX_ROOT_ID : spdxIdOf(ref));
  const rels: Spdx23Document['relationships'] = [{ spdxElementId: 'SPDXRef-DOCUMENT', relationshipType: 'DESCRIBES', relatedSpdxElement: SPDX_ROOT_ID }];
  for (const d of m.dependencies) {
    for (const to of d.dependsOn) {
      const child = byRef.get(to);
      if (child?.scope === 'development') rels.push({ spdxElementId: idOf(to), relationshipType: 'DEV_DEPENDENCY_OF', relatedSpdxElement: idOf(d.ref) });
      else rels.push({ spdxElementId: idOf(d.ref), relationshipType: 'DEPENDS_ON', relatedSpdxElement: idOf(to) });
    }
  }
  rels.sort((a, b) => cmp(a.spdxElementId, b.spdxElementId) || cmp(a.relationshipType, b.relationshipType) || cmp(a.relatedSpdxElement, b.relatedSpdxElement));
  const doc: Spdx23Document = {
    spdxVersion: 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: `${m.target.ref}@${m.sourceRevision}`,
    documentNamespace: `https://spdx.org/spdxdocs/cvecatcher-${uuid}`,
    creationInfo: {
      created: m.generatedAt.replace(/\.\d+Z$/, 'Z'),
      creators: [toolCreator(TOOL.name, TOOL.version), toolCreator(m.generator.name, m.generator.version), 'Organization: cvecatcher'],
      comment: `Inventory of ${m.target.ref} at ${m.sourceRevision} (cvecatcher SBOM ${m.sbomId}).`,
    },
    documentDescribes: [SPDX_ROOT_ID],
    packages: [root, ...m.components.map(toPackage)],
    relationships: rels,
  };
  if (m.gaps.length) doc.comment = `Incomplete: the inventory names ${m.gaps.length} gap(s).\n${m.gaps.map((g) => `cvecatcher:gap ${gapLine(g)}`).join('\n')}`;
  return doc;
}

/** Sbom -> SPDX 2.3 JSON object. Pure and deterministic. */
export function exportSpdx23(sbom: Sbom, target: Target, facts?: ReadonlyMap<string, ComponentFacts>): Spdx23Document {
  return modelToSpdx23(buildExportModel(sbom, target, facts));
}
