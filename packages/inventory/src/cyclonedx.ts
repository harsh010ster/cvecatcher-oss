/**
 * CycloneDX <-> domain mapping. Pure and deterministic: identical input gives byte-identical output.
 * - cycloneDxToSbom(): tool output (cdxgen / syft CycloneDX JSON) -> Sbom with Asset components.
 * - sbomToCycloneDx(): Sbom -> CycloneDX 1.6 document for Dependency-Track.
 * - openVexToCycloneDxVex(): Dependency-Track only ingests CycloneDX VEX, so OpenVEX is translated.
 */
import { assetId, canonicalJson, sha256Hex } from '@cvecatcher/contracts';
import type { Asset, Ecosystem, OpenVexDocument, Sbom, Target, TenantId } from '@cvecatcher/contracts';
import { ecosystemFromPurlType, packageNameFromPurl, parsePurl, type Purl } from './purl.js';

// ---------------------------------------------------------------- input shape (only the fields we read)
export interface CdxProperty {
  name?: string;
  value?: string;
}
export interface CdxComponent {
  'bom-ref'?: string;
  type?: string;
  /** CycloneDX component scope: required | optional | excluded. */
  scope?: string;
  group?: string;
  name?: string;
  version?: string;
  purl?: string;
  cpe?: string;
  properties?: CdxProperty[];
  evidence?: { occurrences?: { location?: string }[] };
  components?: CdxComponent[];
}
export interface CdxTool {
  name?: string;
  version?: string;
}
export interface CdxBom {
  bomFormat?: string;
  specVersion?: string;
  metadata?: {
    timestamp?: string;
    /** 1.5+: { components: [...] }; 1.4 and older: an array. */
    tools?: CdxTool[] | { components?: CdxTool[] };
    component?: CdxComponent;
  };
  components?: CdxComponent[];
  dependencies?: { ref?: string; dependsOn?: string[] }[];
}

export class InvalidCycloneDxError extends Error {
  constructor(msg: string) {
    super(`Invalid CycloneDX document: ${msg}`);
    this.name = 'InvalidCycloneDxError';
  }
}

/** Parses tool stdout / file content. Throws InvalidCycloneDxError (never echoes the content). */
export function parseCycloneDxJson(text: string): CdxBom {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new InvalidCycloneDxError('not JSON');
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) throw new InvalidCycloneDxError('not an object');
  const bom = doc as CdxBom;
  if (bom.bomFormat !== 'CycloneDX') throw new InvalidCycloneDxError('bomFormat is not CycloneDX');
  if (bom.components !== undefined && !Array.isArray(bom.components)) throw new InvalidCycloneDxError('components is not an array');
  if (bom.dependencies !== undefined && !Array.isArray(bom.dependencies)) throw new InvalidCycloneDxError('dependencies is not an array');
  return bom;
}

/** Version of the named tool from metadata.tools (both 1.4 array and 1.5+ object forms). */
export function bomToolVersion(bom: CdxBom, toolName: string): string | undefined {
  const tools = bom.metadata?.tools;
  const list = Array.isArray(tools) ? tools : tools?.components ?? [];
  return list.find((t) => t?.name?.toLowerCase() === toolName.toLowerCase())?.version;
}

// ---------------------------------------------------------------- helpers
/** Code-point comparison: locale-independent, so ordering is identical on every machine. */
export function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function normalizePath(raw: string | undefined, basePath: string | undefined, tempRoot?: string): string | undefined {
  if (!raw) return undefined;
  let p = raw.replace(/\\/g, '/');
  if (basePath) {
    const base = basePath.replace(/\\/g, '/').replace(/\/+$/, '') + '/';
    if (p.startsWith(base)) p = p.slice(base.length);
    // cdxgen rewrites paths under ITS temp dir relative to that dir, not to the scanned path. A checkout under the OS
    // temp dir then yields "vc-checkout-x/sub/package-lock.json" (dogfood: 9 of 12 OSS repos; unstable asset ids).
    if (tempRoot) {
      const root = tempRoot.replace(/\\/g, '/').replace(/\/+$/, '') + '/';
      if (base.startsWith(root)) {
        const rel = base.slice(root.length);
        if (rel && p.startsWith(rel)) p = p.slice(rel.length);
      }
    }
  }
  p = p.replace(/^(\.\/)+/, '').replace(/^\/+/, '');
  return p || undefined;
}

/**
 * Every manifest a component was found in. cdxgen merges one purl found in several lockfiles into ONE component
 * with several "SrcFile" properties (dogfood: excalidraw, prometheus, defectdojo, plausible, jellyfin); each is a
 * separate occurrence with its own owner and lifecycle. syft: "syft:location:N:path" (lowest N); otherwise
 * evidence.occurrences[0]. Normalized, de-duplicated and sorted.
 */
export function manifestPathsOf(c: CdxComponent, basePath: string | undefined, tempRoot?: string): string[] {
  const props = c.properties ?? [];
  const src = props.filter((p) => p?.name === 'SrcFile' && p.value).map((p) => normalizePath(p.value, basePath, tempRoot)).filter((x): x is string => !!x);
  if (src.length) return [...new Set(src)].sort(cmp);
  const syft = props
    .map((p) => ({ m: /^syft:location:(\d+):path$/.exec(p?.name ?? ''), v: p?.value }))
    .filter((x): x is { m: RegExpExecArray; v: string } => !!x.m && !!x.v)
    .sort((a, b) => Number(a.m[1]) - Number(b.m[1]))[0];
  const one = syft ? normalizePath(syft.v, basePath) : normalizePath(c.evidence?.occurrences?.find((o) => o?.location)?.location, basePath);
  return one ? [one] : [];
}

const propValue = (c: CdxComponent, name: string) => c.properties?.find((p) => p?.name === name)?.value;
const basenameOf = (p: string) => p.slice(p.lastIndexOf('/') + 1);

/**
 * First-party code, not a dependency (dogfood excalidraw, mastodon): a workspace package's own package.json
 * (cdxgen `cdx:npm:is_workspace`) and yarn berry workspace placeholders (`0.0.0-use.local`). Matching the repo's own
 * source against the advisories for its published releases is wrong: HEAD may already contain the fix.
 * The same package consumed from a registry by another lockfile keeps that lockfile's asset.
 */
export function isFirstPartyOccurrence(c: CdxComponent, version: string, manifestPath: string | undefined): boolean {
  if (/(^|-)use\.local$/.test(version)) return true;
  return propValue(c, 'cdx:npm:is_workspace') === 'true' && !!manifestPath && basenameOf(manifestPath) === 'package.json';
}

/** git / URL sources (purl vcs_url / download_url qualifiers): the version is not a registry version (dogfood DefectDojo). */
export function isNonRegistry(purl: string | undefined): boolean {
  if (!purl) return false;
  const q = purl.indexOf('?');
  if (q < 0) return false;
  return /(^|&)(vcs_url|download_url)=/.test(purl.slice(q + 1).split('#')[0]!);
}

function flatten(list: CdxComponent[] | undefined, out: CdxComponent[] = []): CdxComponent[] {
  for (const c of list ?? []) {
    if (!c || typeof c !== 'object') continue;
    out.push(c);
    flatten(c.components, out);
  }
  return out;
}

function hasIdentifier(c: CdxComponent): boolean {
  return (!!c.purl && parsePurl(c.purl) !== null) || !!c.cpe;
}

/**
 * Direct vs transitive from the dependency graph.
 * "Project nodes" are the root (metadata.component), its nested sub-projects (cdxgen -r), and graph nodes that are not packages.
 * 1. If any project node has edges: direct = a child of a project node.
 * 2. Else if the graph has edges: direct = no incoming edge from a package.
 * 3. No graph at all (e.g. some image scans): everything is direct.
 */
function directResolver(bom: CdxBom, components: CdxComponent[]): (ref: string | undefined) => boolean {
  const edges = new Map<string, string[]>();
  for (const d of bom.dependencies ?? []) {
    if (!d?.ref) continue;
    edges.set(d.ref, [...(edges.get(d.ref) ?? []), ...(d.dependsOn ?? []).filter((x): x is string => typeof x === 'string')]);
  }
  const hasEdges = [...edges.values()].some((v) => v.length > 0);
  if (!hasEdges) return () => true;

  const typeOf = new Map<string, string>();
  for (const c of components) {
    const parsed = c.purl ? parsePurl(c.purl) : null;
    if (c['bom-ref'] && parsed) typeOf.set(c['bom-ref'], parsed.type);
  }
  const packageRefs = new Set(components.filter(hasIdentifier).map((c) => c['bom-ref']).filter((r): r is string => !!r));
  const projectNodes = new Set<string>();
  const root = bom.metadata?.component;
  for (const c of root ? flatten([root]) : []) if (c['bom-ref']) projectNodes.add(c['bom-ref']);
  for (const ref of edges.keys()) if (!packageRefs.has(ref)) projectNodes.add(ref);
  // A sub-project listed as a top-level component (with a purl) is still a project node if the root points at it
  // and it is not itself a package node; packages are never promoted to project nodes.
  for (const p of projectNodes) if (packageRefs.has(p)) projectNodes.delete(p);

  const fromProjects = new Set<string>();
  for (const p of projectNodes) for (const child of edges.get(p) ?? []) fromProjects.add(child);
  const hasIncoming = new Set<string>();
  for (const [from, to] of edges) if (packageRefs.has(from)) for (const t of to) hasIncoming.add(t);
  // Rule 1 applies per ecosystem (purl type): in a mixed repo the root is often another ecosystem's project
  // (mastodon: the gem project; monica: the composer project), whose edges say nothing about the npm tree.
  const typesFromProjects = new Set([...fromProjects].map((r) => typeOf.get(r)).filter((t): t is string => !!t));
  return (ref) => {
    if (!ref) return true;
    const t = typeOf.get(ref);
    if (t && typesFromProjects.has(t)) return fromProjects.has(ref);
    if (!t && fromProjects.size > 0) return fromProjects.has(ref);
    return !hasIncoming.has(ref);
  };
}

// ---------------------------------------------------------------- CycloneDX -> Sbom
export interface CycloneDxToSbomOptions {
  tenantId: TenantId;
  targetId: string;
  /** ISO-8601 UTC. Comes from the injected Clock, never from the BOM, so ids are reproducible. */
  generatedAt: string;
  generator: { name: string; version: string };
  /** Commit SHA or image digest. Defaults to metadata.component.version, then "unknown". */
  sourceRevision?: string;
  /** Absolute checkout path to strip from manifest paths (cdxgen reports absolute SrcFile paths). */
  basePath?: string;
  /** The temp dir cdxgen may make paths relative to (os.tmpdir() of the run); stripped as a second line of defence. */
  tempRoot?: string;
}

/**
 * How certain a component's version is (contracts v0.3 Asset.versionStatus). Without installing dependencies, cdxgen
 * reports range bounds for unpinned requirements and raw Maven placeholders; matching those produced false findings.
 */
export function versionStatusOf(c: CdxComponent, version: string, eco: Ecosystem | undefined): 'exact' | 'range' | 'unresolved' {
  const v = version.trim();
  if (!v || v.includes('${') || /^[[(]/.test(v) || /[,)\]]$/.test(v)) return 'unresolved';
  const props = c.properties ?? [];
  const spec = props.find((p) => p?.name === 'cdx:pypi:versionSpecifiers')?.value?.trim();
  if (eco === 'pypi' && spec && !/^\(?\s*===?\s*[^,<>!~*]+\)?$/.test(spec)) return 'range';
  return 'exact';
}

/**
 * contracts v0.3 usage scope from cdxgen properties (what cycloneDxToAssets uses).
 * - npm dev flag, poetry dev group and any PEP 735 dependency group (`cdx:pyproject:group`: testing, typing, lint, docs;
 *   dogfood paperless-ngx) -> development.
 * - npm optional flag -> optional.
 * - CycloneDX scopes "optional" and "excluded" alone say nothing about usage: cdxgen derives them from its source-import
 *   analysis ("not imported"), not from the package manager (dogfood mastodon: 656 false 'optional'; WP-43, dogfood
 *   deno-fresh: the root import `rollup@4.55.1` came out "excluded" and was scored as dev-only).
 */
export function componentUsageScope(c: CdxComponent): 'runtime' | 'development' | 'optional' | undefined {
  const props = c.properties ?? [];
  const flag = (n: string) => props.some((p) => p?.name === n && p.value === 'true');
  if (flag('cdx:npm:package:development') || flag('cdx:poetry:group:dev') || props.some((p) => p?.name === 'cdx:pyproject:group' && !!p.value)) return 'development';
  if (flag('cdx:npm:package:optional')) return 'optional';
  return undefined;
}

/**
 * @deprecated WP-43: use componentUsageScope. Kept only because `test/attribution.test.ts` (outside WP-43's paths)
 * still pins the old rule that CycloneDX scope "excluded" means development; cycloneDxToAssets no longer uses it.
 * TODO: delete it and switch that test to componentUsageScope.
 */
export function usageScopeOf(c: CdxComponent): 'runtime' | 'development' | 'optional' | undefined {
  return componentUsageScope(c) ?? (c.scope === 'excluded' ? 'development' : undefined);
}

/** Replaces the version of a purl string, keeping qualifiers and subpath verbatim. */
function withPurlVersion(purl: string, version: string): string {
  const end = purl.search(/[?#]/);
  const path = end < 0 ? purl : purl.slice(0, end);
  const at = path.lastIndexOf('@');
  return `${at > path.indexOf('/') ? path.slice(0, at) : path}@${encodeURIComponent(version)}${end < 0 ? '' : purl.slice(end)}`;
}

/**
 * JS lockfile quirks of cdxgen, fixed before ids are computed so they stay stable when cdxgen fixes them upstream (WP-43,
 * dogfood deno-fresh):
 * - JSR packages: cdxgen emits `jsr:@std/http@1.0.25` as `pkg:npm/%40jsr/std__http@1.0.25` (cdx:deno:source = jsr).
 *   They are not npm packages and OSV has no JSR ecosystem: rewritten to `pkg:jsr/%40std/http@1.0.25`, which has no
 *   ecosystem and so lands in the "not checked" coverage gap instead of being counted as checked npm.
 * - Deno peer suffixes: cdxgen copies deno.lock keys verbatim, so versions read `7.3.1_%40types%2Bnode%4024.9.2`.
 *   "_" is not legal in npm SemVer: the version is cut at the first "_" (`pkg:npm/vite@7.3.1`).
 */
export function normalizeJsPurl(c: CdxComponent, purl: string, parsed: Purl): { purl: string; parsed: Purl } {
  if (parsed.type !== 'npm') return { purl, parsed };
  const source = propValue(c, 'cdx:deno:source');
  if (source === 'jsr' || (source === undefined && parsed.namespace === '@jsr' && basenameOf(manifestPathsOf(c, undefined)[0] ?? '') === 'deno.lock')) {
    const key = propValue(c, 'cdx:deno:jsrKey');
    let scope: string | undefined;
    let name: string | undefined;
    let version = parsed.version;
    const fromKey = key ? /^@([^/@]+)\/([^@]+)@(.+)$/.exec(key) : null;
    if (fromKey) [, scope, name, version] = fromKey;
    else if (parsed.namespace === '@jsr') [scope, name] = parsed.name.split('__');
    if (scope && name && version) {
      const out = `pkg:jsr/${encodeURIComponent(`@${scope}`)}/${encodeURIComponent(name)}@${encodeURIComponent(version)}`;
      const p = parsePurl(out);
      if (p) return { purl: out, parsed: p };
    }
    return { purl, parsed };
  }
  const v = parsed.version;
  const cut = v ? v.indexOf('_') : -1;
  if (v && cut > 0 && /^v?\d+\.\d+\.\d+/.test(v)) {
    const out = withPurlVersion(purl, v.slice(0, cut));
    const p = parsePurl(out);
    if (p) return { purl: out, parsed: p };
  }
  return { purl, parsed };
}

/**
 * Maps CycloneDX components to Assets: one per (purl or cpe, manifest path). Components with neither a valid purl
 * nor a cpe are skipped, and so are first-party workspace occurrences (isFirstPartyOccurrence).
 * A component found in several manifests carries cdxgen's merged flags, so its usage scope is only kept when it was
 * found in a single manifest; per-lockfile scope comes from reconcile.
 */
export function cycloneDxToAssets(bom: CdxBom, opts: Pick<CycloneDxToSbomOptions, 'tenantId' | 'targetId' | 'basePath' | 'tempRoot'>): Asset[] {
  const all = flatten(bom.components);
  const isDirect = directResolver(bom, all);
  const byId = new Map<string, Asset>();

  for (const c of all) {
    const raw = c.purl ? parsePurl(c.purl) : null;
    const norm = raw && c.purl ? normalizeJsPurl(c, c.purl, raw) : null;
    const parsed = norm?.parsed ?? null;
    const purl = norm?.purl;
    const cpe = c.cpe || undefined;
    if (!purl && !cpe) continue;
    const name = parsed ? packageNameFromPurl(parsed) : c.group ? `${c.group}/${c.name ?? ''}` : c.name;
    if (!name) continue;
    const version = parsed?.version ?? c.version ?? '';
    const direct = isDirect(c['bom-ref']);
    const eco = parsed ? ecosystemFromPurlType(parsed.type) : undefined;
    const paths = manifestPathsOf(c, opts.basePath, opts.tempRoot);
    const scope = paths.length > 1 ? undefined : componentUsageScope(c);
    const status = isNonRegistry(purl) ? 'unresolved' : versionStatusOf(c, version, eco);

    for (const manifestPath of paths.length ? paths : [undefined]) {
      if (isFirstPartyOccurrence(c, version, manifestPath)) continue;
      const id = assetId(opts.tenantId, opts.targetId, manifestPath, (purl ?? cpe)!);
      const existing = byId.get(id);
      if (existing) {
        existing.location.direct ||= direct;
        // Same package reported twice for one manifest: it is dev-only only if every occurrence is.
        if (existing.location.scope !== scope) delete existing.location.scope;
        continue;
      }
      const asset: Asset = {
        id,
        tenantId: opts.tenantId,
        kind: c.type === 'container' ? 'image' : 'package',
        name,
        version,
        location: { targetId: opts.targetId, direct },
      };
      if (purl) asset.purl = purl;
      if (cpe) asset.cpe = cpe;
      if (eco) asset.ecosystem = eco;
      if (manifestPath) asset.location.manifestPath = manifestPath;
      if (scope) asset.location.scope = scope;
      if (status !== 'exact') asset.versionStatus = status;
      byId.set(id, asset);
    }
  }

  return [...byId.values()].sort(
    (a, b) => cmp(a.purl ?? a.cpe ?? '', b.purl ?? b.cpe ?? '') || cmp(a.location.manifestPath ?? '', b.location.manifestPath ?? '') || cmp(a.id, b.id),
  );
}

/** Hash of the component set (order-independent). Two SBOMs with the same hash describe the same inventory. */
export function componentSetHash(components: readonly Asset[]): string {
  const rows = components
    .map((a) => ({
      id: a.id,
      kind: a.kind,
      purl: a.purl,
      cpe: a.cpe,
      ecosystem: a.ecosystem,
      name: a.name,
      version: a.version,
      manifestPath: a.location.manifestPath,
      direct: a.location.direct,
    }))
    .sort((a, b) => cmp(a.id, b.id) || cmp(canonicalJson(a), canonicalJson(b)));
  return sha256Hex(canonicalJson(rows));
}

export function sbomId(parts: { tenantId: TenantId; targetId: string; sourceRevision: string; generatedAt: string; componentHash: string }): string {
  return `sbom_${sha256Hex(canonicalJson(parts)).slice(0, 32)}`;
}

export function cycloneDxToSbom(bom: CdxBom, opts: CycloneDxToSbomOptions): Sbom {
  const components = cycloneDxToAssets(bom, opts);
  const sourceRevision = opts.sourceRevision || bom.metadata?.component?.version || 'unknown';
  return {
    id: sbomId({ tenantId: opts.tenantId, targetId: opts.targetId, sourceRevision, generatedAt: opts.generatedAt, componentHash: componentSetHash(components) }),
    tenantId: opts.tenantId,
    targetId: opts.targetId,
    format: 'cyclonedx-1.6',
    generatedAt: opts.generatedAt,
    generator: { name: opts.generator.name, version: opts.generator.version },
    sourceRevision,
    components,
  };
}

// ---------------------------------------------------------------- Sbom -> CycloneDX (Dependency-Track upload)
function uuidFromHex(hex: string): string {
  const h = hex.padEnd(32, '0');
  // RFC 4122 layout with version 5 / variant bits set, so validators accept it.
  const v = `5${h.slice(13, 16)}`;
  const variant = ((parseInt(h[16]!, 16) & 0x3) | 0x8).toString(16) + h.slice(17, 20);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${v}-${variant}-${h.slice(20, 32)}`;
}

export interface CycloneDxOutComponent {
  'bom-ref': string;
  type: 'library' | 'container';
  name: string;
  group?: string;
  /** Absent when only a range/bound is known (Asset.versionStatus range/unresolved): never exported as exact. */
  version?: string;
  purl?: string;
  cpe?: string;
  properties?: { name: string; value: string }[];
}

export interface CycloneDxOutDocument {
  bomFormat: 'CycloneDX';
  specVersion: '1.6';
  serialNumber: string;
  version: 1;
  metadata: {
    timestamp: string;
    tools: { components: { type: 'application'; name: string; version: string }[] };
    component: { 'bom-ref': string; type: 'application' | 'container'; name: string; version: string };
  };
  components: CycloneDxOutComponent[];
  dependencies: { ref: string; dependsOn: string[] }[];
}

export const MANIFEST_PATH_PROPERTY = 'cvecatcher:manifestPath';
const ROOT_REF = 'cvecatcher:root';

/**
 * Rebuilds a CycloneDX 1.6 document from a stored Sbom. Components are de-duplicated by purl (or cpe),
 * which is also the bom-ref, so OpenVEX product ids (purls) line up with Dependency-Track components.
 */
export function sbomToCycloneDx(sbom: Sbom, target: Target): CycloneDxOutDocument {
  const byRef = new Map<string, { c: CycloneDxOutComponent; paths: Set<string>; direct: boolean }>();
  for (const a of sbom.components) {
    const ref = a.purl ?? a.cpe;
    if (!ref) continue;
    let entry = byRef.get(ref);
    if (!entry) {
      const parsed = a.purl ? parsePurl(a.purl) : null;
      // dogfood home-assistant bug 4: `Django>=4.2` must not become "Django 4.2 is installed" downstream.
      const inexact = a.versionStatus !== undefined && a.versionStatus !== 'exact';
      const c: CycloneDxOutComponent = {
        'bom-ref': ref,
        type: a.kind === 'image' ? 'container' : 'library',
        name: parsed?.name ?? a.name,
        ...(inexact ? {} : { version: a.version }),
      };
      if (parsed?.namespace) c.group = parsed.namespace;
      if (a.purl) c.purl = inexact ? a.purl.replace(/@[^?#]*/, '') : a.purl;
      if (inexact) c.properties = [{ name: 'cvecatcher:versionStatus', value: a.versionStatus! }, { name: 'cvecatcher:versionBound', value: a.version }];
      if (a.cpe) c.cpe = a.cpe;
      entry = { c, paths: new Set(), direct: false };
      byRef.set(ref, entry);
    }
    if (a.location.manifestPath) entry.paths.add(a.location.manifestPath);
    entry.direct ||= a.location.direct;
  }
  const entries = [...byRef.values()].sort((a, b) => cmp(a.c['bom-ref'], b.c['bom-ref']));
  const components = entries.map(({ c, paths }) => {
    const sortedPaths = [...paths].sort(cmp);
    return sortedPaths.length ? { ...c, properties: [...(c.properties ?? []), ...sortedPaths.map((value) => ({ name: MANIFEST_PATH_PROPERTY, value }))] } : c;
  });
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${uuidFromHex(sha256Hex(`${sbom.tenantId}|${sbom.id}`))}`,
    version: 1,
    metadata: {
      timestamp: sbom.generatedAt,
      tools: { components: [{ type: 'application', name: sbom.generator.name, version: sbom.generator.version }] },
      component: { 'bom-ref': ROOT_REF, type: target.kind === 'image' ? 'container' : 'application', name: target.ref, version: sbom.sourceRevision },
    },
    components,
    dependencies: [{ ref: ROOT_REF, dependsOn: entries.filter((e) => e.direct).map((e) => e.c['bom-ref']) }],
  };
}

// ---------------------------------------------------------------- OpenVEX -> CycloneDX VEX
const STATE: Record<OpenVexDocument['statements'][number]['status'], string> = {
  not_affected: 'not_affected',
  affected: 'exploitable',
  fixed: 'resolved',
  under_investigation: 'in_triage',
};

const JUSTIFICATION: Record<string, string> = {
  component_not_present: 'code_not_present',
  vulnerable_code_not_present: 'code_not_present',
  vulnerable_code_not_in_execute_path: 'code_not_reachable',
  vulnerable_code_cannot_be_controlled_by_adversary: 'protected_by_mitigating_control',
  inline_mitigations_already_exist: 'protected_by_mitigating_control',
};

function vulnSource(id: string): { name: string } {
  if (/^CVE-/i.test(id)) return { name: 'NVD' };
  if (/^GHSA-/i.test(id)) return { name: 'GITHUB' };
  return { name: 'OSV' };
}

export interface CycloneDxVexDocument {
  bomFormat: 'CycloneDX';
  specVersion: '1.6';
  version: 1;
  metadata: { timestamp: string };
  vulnerabilities: {
    'bom-ref': string;
    id: string;
    source: { name: string };
    analysis: { state: string; justification?: string; detail?: string; response?: string[] };
    affects: { ref: string }[];
  }[];
}

export function openVexToCycloneDxVex(doc: OpenVexDocument): CycloneDxVexDocument {
  const vulnerabilities = doc.statements
    .map((s) => {
      const analysis: CycloneDxVexDocument['vulnerabilities'][number]['analysis'] = { state: STATE[s.status] };
      const j = s.justification ? JUSTIFICATION[s.justification] : undefined;
      if (j) analysis.justification = j;
      const detail = [s.impact_statement, s.action_statement].filter(Boolean).join('\n');
      if (detail) analysis.detail = detail;
      if (s.status === 'fixed') analysis.response = ['update'];
      const affects = [...new Set(s.products.map((p) => p['@id']))].sort(cmp).map((ref) => ({ ref }));
      return { id: s.vulnerability.name, source: vulnSource(s.vulnerability.name), analysis, affects };
    })
    .sort((a, b) => cmp(a.id, b.id) || cmp(canonicalJson(a), canonicalJson(b)))
    .map((v, i) => ({ 'bom-ref': `vex-${i + 1}`, ...v }));
  return { bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, metadata: { timestamp: doc.timestamp }, vulnerabilities };
}
