/**
 * The format-neutral export model both serializers (CycloneDX 1.6, SPDX 2.3) are built from, so the two
 * documents always list the same components, graph, labels and gaps.
 *
 * - One component per package identity (purl, else CPE): an Asset found in several manifests is one component with
 *   several manifest paths (cdxgen does the same; per-occurrence detail stays in our own store).
 * - Dependency graph: the target's root depends on every direct component; transitive edges come from
 *   Asset.location.introducedBy chains ("name@version" from the direct dependency down). A transitive component whose
 *   chain is unknown has no incoming edge rather than an invented one.
 * - A non-exact version (range / unresolved) is never exported as a version: the purl loses its version and the
 *   bound is a property, so no consumer mistakes `Django>=4.2` for "Django 4.2 is installed".
 * - Pure and deterministic: everything is sorted; time comes from the Sbom.
 */
import { sha256Hex, type Asset, type CoverageGap, type Sbom, type Target } from '@cvecatcher/contracts';
import { cmp } from '../util.js';
import { componentProvenance, type ComponentProvenance } from './provenance.js';

export type HashAlgorithm = 'MD5' | 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512' | 'SHA3-256' | 'SHA3-512';

/**
 * Facts the Asset contract cannot carry yet (licences, hashes, supplier): supplied by the caller where known, keyed
 * by component ref (purl, else CPE). Contract-change request: Asset.licenses / Asset.hashes.
 */
export interface ComponentFacts {
  /** SPDX licence ids or expressions, as declared by the package. */
  licenses?: string[];
  hashes?: { alg: HashAlgorithm; content: string }[];
  /** Supplier / publisher; defaults to Asset.vendor. */
  supplier?: string;
}

export interface ExportComponent {
  /** purl (as stored, with version), else CPE: unique within the document. */
  ref: string;
  kind: 'library' | 'container' | 'os-package';
  name: string;
  group?: string;
  /** Exact version only. */
  version?: string;
  /** For non-exact versions: the bound or text the inventory saw ("4.2", "${revision}"). */
  versionBound?: string;
  versionStatus: 'exact' | 'range' | 'unresolved';
  /** Exported purl: without a version when the version is not exact. */
  purl?: string;
  cpe?: string;
  ecosystem?: string;
  supplier?: string;
  licenses: string[];
  hashes: { alg: HashAlgorithm; content: string }[];
  direct: boolean;
  scope?: 'runtime' | 'development' | 'optional' | 'build';
  /** Repo-relative manifest paths, sorted. */
  manifestPaths: string[];
  /** Best label first, then every other label seen across occurrences. */
  provenance: ComponentProvenance[];
}

export interface ExportModel {
  tenantId: string;
  sbomId: string;
  target: { id: string; ref: string; kind: Target['kind'] };
  sourceRevision: string;
  generatedAt: string;
  generator: { name: string; version: string };
  rootRef: string;
  components: ExportComponent[];
  /** ref -> sorted refs it depends on; the root's entry lists the direct components. */
  dependencies: { ref: string; dependsOn: string[] }[];
  /** Named gaps: what the inventory knows it did not see. Typed gaps first, then text-only ones. */
  gaps: { kind: string; detail: string; path?: string; count: number }[];
}

export class SbomExportError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SbomExportError';
  }
}

const PROVENANCE_RANK: readonly ComponentProvenance[] = ['lockfile', 'package-db', 'manifest', 'resolved', 'fingerprint', 'estimated'];

function stripPurlVersion(purl: string): string {
  // pkg:type/ns/name@version?qualifiers#subpath -> pkg:type/ns/name?qualifiers#subpath. The version is after the LAST
  // "@" before the qualifiers (an npm scope "@scope" is part of the name, raw or encoded).
  return purl.replace(/@[^@?#/]*(?=[?#]|$)/, '');
}

/** CPE 2.3 with its version field (the 6th) as "*": a range bound is not a version. */
function cpeWithoutVersion(cpe: string): string {
  const f = cpe.split(':');
  if (f.length >= 6 && f[0] === 'cpe' && f[1] === '2.3') f[5] = '*';
  return f.join(':');
}

/**
 * The document ref of an asset: its purl (else CPE) as stored when the version is exact. A non-exact version never
 * appears in a ref (tools match bom-refs and CPEs): the version-less purl/CPE plus a short hash keeps refs unique.
 */
function exportRefOf(a: Pick<Asset, 'purl' | 'cpe' | 'versionStatus'>): string | undefined {
  const raw = a.purl ?? a.cpe;
  if (!raw || (a.versionStatus ?? 'exact') === 'exact') return raw;
  const base = a.purl ? stripPurlVersion(a.purl) : cpeWithoutVersion(a.cpe!);
  return `${base}#unresolved-${sha256Hex(raw).slice(0, 12)}`;
}

function purlParts(purl: string): { type: string; namespace?: string; name: string } | null {
  const m = /^pkg:([a-zA-Z.+-][a-zA-Z0-9.+-]*)\/([^?#@]+)/.exec(purl);
  if (!m) return null;
  const segs = m[2]!.split('/').filter(Boolean).map((s) => {
    try {
      return decodeURIComponent(s);
    } catch {
      return s;
    }
  });
  const name = segs.pop();
  if (!name) return null;
  return { type: m[1]!.toLowerCase(), ...(segs.length ? { namespace: segs.join('/') } : {}), name };
}

const OS_TYPES = new Set(['deb', 'apk', 'rpm', 'alpm']);

/** The root ref of a target's document. */
export function rootRefOf(target: Pick<Target, 'id'>): string {
  return `cvecatcher:target:${target.id}`;
}

function gapsOf(sbom: Sbom): ExportModel['gaps'] {
  const typed: ExportModel['gaps'] = (sbom.gaps ?? []).map((g: CoverageGap) => ({ kind: g.kind, detail: g.detail, ...(g.path ? { path: g.path } : {}), count: g.count }));
  const seen = new Set(typed.map((g) => g.detail));
  const text: ExportModel['gaps'] = (sbom.coverageGaps ?? []).filter((t) => !seen.has(t)).map((detail) => ({ kind: 'untyped', detail, count: 1 }));
  return [...typed, ...text].sort((a, b) => cmp(a.kind, b.kind) || cmp(a.path ?? '', b.path ?? '') || cmp(a.detail, b.detail));
}

export function buildExportModel(sbom: Sbom, target: Target, facts: ReadonlyMap<string, ComponentFacts> = new Map()): ExportModel {
  if (sbom.targetId !== target.id) throw new SbomExportError('SBOM does not belong to the given target');
  if (sbom.tenantId !== target.tenantId) throw new SbomExportError('SBOM and target belong to different tenants');

  interface Acc { c: ExportComponent; paths: Set<string>; labels: Set<ComponentProvenance>; scopes: Set<string | undefined> }
  const byRef = new Map<string, Acc>();
  const sorted = [...sbom.components].sort((a, b) => cmp(a.id, b.id));
  for (const a of sorted) {
    const ref = exportRefOf(a);
    if (!ref) continue; // contract: at least one of purl or cpe; an asset with neither cannot be named in an SBOM
    let acc = byRef.get(ref);
    if (!acc) {
      const status = a.versionStatus ?? 'exact';
      const parts = a.purl ? purlParts(a.purl) : null;
      const f = facts.get((a.purl ?? a.cpe)!);
      const kind: ExportComponent['kind'] = a.kind === 'image' ? 'container' : parts && OS_TYPES.has(parts.type) ? 'os-package' : 'library';
      const c: ExportComponent = {
        ref,
        kind,
        name: parts?.name ?? a.name,
        versionStatus: status,
        licenses: [...new Set(f?.licenses ?? [])].sort(cmp),
        hashes: [...(f?.hashes ?? [])].map((h) => ({ alg: h.alg, content: h.content.toLowerCase() })).sort((x, y) => cmp(x.alg, y.alg) || cmp(x.content, y.content)),
        direct: false,
        manifestPaths: [],
        provenance: [],
      };
      if (parts?.namespace) c.group = parts.namespace;
      if (status === 'exact') {
        if (a.version) c.version = a.version;
      } else if (a.version) c.versionBound = a.version;
      if (a.purl) c.purl = status === 'exact' ? a.purl : stripPurlVersion(a.purl);
      if (a.cpe) c.cpe = status === 'exact' ? a.cpe : cpeWithoutVersion(a.cpe);
      if (a.ecosystem) c.ecosystem = a.ecosystem;
      const supplier = f?.supplier ?? a.vendor;
      if (supplier) c.supplier = supplier;
      acc = { c, paths: new Set(), labels: new Set(), scopes: new Set() };
      byRef.set(ref, acc);
    }
    acc.c.direct ||= a.location.direct;
    if (a.location.manifestPath) acc.paths.add(a.location.manifestPath);
    acc.labels.add(componentProvenance(a));
    acc.scopes.add(a.location.scope);
  }

  const components = [...byRef.values()]
    .map(({ c, paths, labels, scopes }) => {
      c.manifestPaths = [...paths].sort(cmp);
      c.provenance = PROVENANCE_RANK.filter((l) => labels.has(l));
      // A scope is only stated when every occurrence agrees (a package dev-only in one lockfile may ship from another).
      if (scopes.size === 1) {
        const s = [...scopes][0];
        if (s) c.scope = s as NonNullable<ExportComponent['scope']>;
      }
      return c;
    })
    .sort((a, b) => cmp(a.ref, b.ref));

  // ---- graph
  const rootRef = rootRefOf(target);
  const refsByNameVersion = new Map<string, string[]>();
  for (const a of sorted) {
    const ref = exportRefOf(a);
    if (!ref) continue;
    const key = `${a.name}@${a.version}`;
    const list = refsByNameVersion.get(key) ?? [];
    if (!list.includes(ref)) list.push(ref);
    refsByNameVersion.set(key, list);
  }
  for (const l of refsByNameVersion.values()) l.sort(cmp);
  const edges = new Map<string, Set<string>>();
  const addEdge = (from: string, to: string) => {
    if (from === to) return;
    if (!edges.has(from)) edges.set(from, new Set());
    edges.get(from)!.add(to);
  };
  for (const c of components) if (c.direct) addEdge(rootRef, c.ref);
  for (const a of sorted) {
    const ref = exportRefOf(a);
    if (!ref || a.location.direct || !a.location.introducedBy) continue;
    for (const chain of a.location.introducedBy) {
      const nodes = chain.map((n) => refsByNameVersion.get(n)?.[0]);
      // Only chains we can name completely; a half-known chain would invent a parent.
      if (nodes.length === 0 || nodes.some((n) => n === undefined)) continue;
      const path = [...(nodes as string[]), ref];
      for (let i = 0; i + 1 < path.length; i++) addEdge(path[i]!, path[i + 1]!);
    }
  }
  if (!edges.has(rootRef)) edges.set(rootRef, new Set());
  const dependencies = [...edges.entries()].map(([ref, to]) => ({ ref, dependsOn: [...to].sort(cmp) })).sort((a, b) => cmp(a.ref, b.ref));

  return {
    tenantId: sbom.tenantId,
    sbomId: sbom.id,
    target: { id: target.id, ref: target.ref, kind: target.kind },
    sourceRevision: sbom.sourceRevision,
    generatedAt: sbom.generatedAt,
    generator: { name: sbom.generator.name, version: sbom.generator.version },
    rootRef,
    components,
    dependencies,
    gaps: gapsOf(sbom),
  };
}

/** Assets of one component ref (for reports that need per-occurrence detail). */
export function assetsByRef(sbom: Sbom): Map<string, Asset[]> {
  const out = new Map<string, Asset[]>();
  for (const a of sbom.components) {
    const ref = a.purl ?? a.cpe;
    if (!ref) continue;
    out.set(ref, [...(out.get(ref) ?? []), a]);
  }
  return out;
}
