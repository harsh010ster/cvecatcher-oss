/**
 * SBOMs that already exist for a repository, found without any customer action, used as SECONDARY evidence:
 *
 *   (a) SBOM files committed to the repository (fetched like dependency files: only matching paths, never source);
 *   (b) SBOMs attached to the repository's recent GitHub releases;
 *   (c) GitHub's dependency-graph SBOM export (GitHub's compute, not the customer's CI minutes).
 *
 * Each document is parsed exactly like a CI upload (parseUploadedSbom: size caps, CycloneDX 1.4-1.6 / SPDX 2.3 JSON
 * only, runner paths dropped) and then COMPARED with our inventory: packages they list that we do not, and versions that
 * differ, become learning items (WP-129 cause classes `package-missing` / `version-differs`). Our inventory is never
 * replaced or extended by them: an SBOM someone else generated is evidence of a possible miss, not ground truth.
 *
 * Nothing found is stored by this module; logs carry origins and counts, never document content or paths' contents.
 */
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { Asset, Ecosystem, GitHubClient, Sbom, Target, TenantContext } from '@cvecatcher/contracts';
import { normalizeEcosystemName } from '@cvecatcher/contracts';
import { cmp } from '../cyclonedx.js';
import { DEFAULT_UPLOAD_LIMITS, UploadRejectedError } from './limits.js';
import { parseUploadedSbom, uploadedSbomToSbom, type UploadedSbomFormat } from './sbom.js';

export type ExistingSbomOrigin = 'repo-file' | 'release-asset' | 'github-dependency-graph';

export interface FoundSbom {
  origin: ExistingSbomOrigin;
  /** Repo path, "<release tag>/<asset name>", or "dependency-graph". */
  locator: string;
  content: string | Uint8Array;
}

/** Why a source produced nothing usable: shown as a named fact, never swallowed. */
export interface DiscoveryNote {
  origin: ExistingSbomOrigin;
  locator?: string;
  kind: 'unavailable' | 'unsupported-format' | 'invalid' | 'too-large' | 'skipped' | 'error';
  detail: string;
}

export interface ExistingSbomFinder {
  readonly origin: ExistingSbomOrigin;
  find(ctx: TenantContext, target: Target): Promise<{ found: FoundSbom[]; notes: DiscoveryNote[] }>;
}

// ---------------------------------------------------------------- (a) files in the repository

const SBOM_NAME = /(\.(cdx|cyclonedx|spdx)\.(json|xml)|\.spdx)$/i;
const SBOM_BASENAME = /^(bom|sbom)(\.[\w-]+)?\.(json|xml)$/i;
const SBOM_DIR = /(^|\/)sboms?\/(?:[^/]+\/)*[^/]+\.(json|xml|spdx)$/i;
/** Test data and third-party trees describe other projects, not this repository. */
const EXCLUDED_DIR = /(^|\/)(node_modules|vendor|third_party|\.git|test|tests|testdata|__tests__|fixtures|__fixtures__|examples?|samples?|spec)\//i;

/** Repo paths that hold an SBOM of the repository itself (*.cdx.json, *.spdx.json, bom.json/xml, sbom/**). */
export function isSbomFilePath(path: string): boolean {
  if (EXCLUDED_DIR.test(path)) return false;
  const base = path.slice(path.lastIndexOf('/') + 1);
  return SBOM_NAME.test(base) || SBOM_BASENAME.test(base) || SBOM_DIR.test(path);
}

export interface RepoFileSbomFinderOptions {
  github: Required<Pick<GitHubClient, 'checkoutFiles'>>;
  /** At most this many files are read (largest repos keep test SBOMs everywhere). Default 20. */
  maxFiles?: number;
  /** Git ref to read; default the target's default branch, else HEAD. */
  ref?: string;
}

export class RepoFileSbomFinder implements ExistingSbomFinder {
  readonly origin = 'repo-file' as const;
  constructor(private readonly opts: RepoFileSbomFinderOptions) {}

  async find(ctx: TenantContext, target: Target): Promise<{ found: FoundSbom[]; notes: DiscoveryNote[] }> {
    if (!isGitHubRepo(target)) return { found: [], notes: [] };
    const co = await this.opts.github.checkoutFiles(ctx, target.ref, this.opts.ref ?? target.defaultBranch ?? 'HEAD', isSbomFilePath);
    try {
      const notes: DiscoveryNote[] = (co.skipped ?? []).map((s) => ({ origin: this.origin, locator: s.path, kind: 'skipped', detail: s.reason }));
      const max = this.opts.maxFiles ?? 20;
      const files = [...co.files].sort((a, b) => cmp(a.path, b.path));
      if (files.length > max) notes.push({ origin: this.origin, kind: 'skipped', detail: `${files.length - max} more SBOM files not read (limit ${max})` });
      const found: FoundSbom[] = [];
      for (const f of files.slice(0, max)) {
        if ((f.size ?? 0) > DEFAULT_UPLOAD_LIMITS.maxSbomBytes) {
          notes.push({ origin: this.origin, locator: f.path, kind: 'too-large', detail: `over ${DEFAULT_UPLOAD_LIMITS.maxSbomBytes} bytes` });
          continue;
        }
        found.push({ origin: this.origin, locator: f.path, content: await readFile(join(co.path, f.path)) });
      }
      return { found, notes };
    } finally {
      await co.cleanup();
    }
  }
}

function isGitHubRepo(target: Target): boolean {
  return target.kind === 'repo' && (target.provider === undefined || target.provider === 'github') && /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(target.ref);
}

// ---------------------------------------------------------------- (b) release assets, (c) dependency graph

/** Structural port of platform-core's GitHubDependencyGraphClient (release half). */
export interface ReleaseSbomPort {
  listReleaseSbomAssets(ctx: TenantContext, repo: string): Promise<{ releaseTag: string; assetId: number; name: string; size: number }[]>;
  downloadReleaseAsset(ctx: TenantContext, repo: string, asset: { assetId: number; size: number }): Promise<{ status: 'ok'; content: Uint8Array } | { status: 'unavailable'; httpStatus: number; reason: string }>;
}

export class ReleaseAssetSbomFinder implements ExistingSbomFinder {
  readonly origin = 'release-asset' as const;
  /** `maxAssets`: documents downloaded per repository (default 5). */
  constructor(private readonly releases: ReleaseSbomPort, private readonly maxAssets = 5) {}

  async find(ctx: TenantContext, target: Target): Promise<{ found: FoundSbom[]; notes: DiscoveryNote[] }> {
    if (!isGitHubRepo(target)) return { found: [], notes: [] };
    const assets = await this.releases.listReleaseSbomAssets(ctx, target.ref);
    const found: FoundSbom[] = [];
    const notes: DiscoveryNote[] = [];
    // Only the newest release that has SBOMs: older releases describe older code.
    const newest = assets[0]?.releaseTag;
    for (const a of assets.filter((x) => x.releaseTag === newest).slice(0, this.maxAssets)) {
      const locator = `${a.releaseTag}/${a.name}`;
      const r = await this.releases.downloadReleaseAsset(ctx, target.ref, a);
      if (r.status === 'ok') found.push({ origin: this.origin, locator, content: r.content });
      else notes.push({ origin: this.origin, locator, kind: r.reason === 'too-large' ? 'too-large' : 'unavailable', detail: `${r.reason} (HTTP ${r.httpStatus})` });
    }
    return { found, notes };
  }
}

/** Structural port of platform-core's GitHubDependencyGraphClient.exportSbom. */
export interface DependencyGraphPort {
  exportSbom(ctx: TenantContext, repo: string): Promise<{ status: 'ok'; spdx: string } | { status: 'unavailable'; httpStatus: number; reason: string }>;
}

export class DependencyGraphSbomFinder implements ExistingSbomFinder {
  readonly origin = 'github-dependency-graph' as const;
  constructor(private readonly graph: DependencyGraphPort) {}

  async find(ctx: TenantContext, target: Target): Promise<{ found: FoundSbom[]; notes: DiscoveryNote[] }> {
    if (!isGitHubRepo(target)) return { found: [], notes: [] };
    const r = await this.graph.exportSbom(ctx, target.ref);
    if (r.status === 'ok') return { found: [{ origin: this.origin, locator: 'dependency-graph', content: r.spdx }], notes: [] };
    return { found: [], notes: [{ origin: this.origin, locator: 'dependency-graph', kind: 'unavailable', detail: `${r.reason} (HTTP ${r.httpStatus})` }] };
  }
}

// ---------------------------------------------------------------- discovery

export interface ExistingSbomDocument {
  origin: ExistingSbomOrigin;
  locator: string;
  format: UploadedSbomFormat;
  sbom: Sbom;
}

export interface ExistingSbomDiscovery {
  documents: ExistingSbomDocument[];
  notes: DiscoveryNote[];
}

/**
 * Runs every finder for the target and parses what they found. A failing finder becomes an `error` note (its class
 * name only); the others still run.
 */
export async function discoverExistingSboms(ctx: TenantContext, target: Target, finders: readonly ExistingSbomFinder[], opts: { generatedAt: string }): Promise<ExistingSbomDiscovery> {
  const documents: ExistingSbomDocument[] = [];
  const notes: DiscoveryNote[] = [];
  for (const f of finders) {
    let result: { found: FoundSbom[]; notes: DiscoveryNote[] };
    try {
      result = await f.find(ctx, target);
    } catch (e) {
      notes.push({ origin: f.origin, kind: 'error', detail: e instanceof Error ? e.name : 'error' });
      continue;
    }
    notes.push(...result.notes);
    for (const doc of result.found) {
      try {
        const parsed = parseUploadedSbom(doc.content);
        const hash = createHash('sha256').update(doc.content).digest('hex').slice(0, 16);
        const sbom = uploadedSbomToSbom(parsed, { tenantId: target.tenantId, targetId: target.id, generatedAt: opts.generatedAt, sourceRevision: `external-${hash}` });
        sbom.generator = { name: `${doc.origin}/${sbom.generator.name.replace(/^upload\//, '')}`, version: sbom.generator.version };
        documents.push({ origin: doc.origin, locator: doc.locator, format: parsed.format, sbom });
      } catch (e) {
        if (!(e instanceof UploadRejectedError)) throw e;
        const kind = e.code === 'unsupported-sbom-format' ? 'unsupported-format' : e.code === 'sbom-too-large' ? 'too-large' : 'invalid';
        notes.push({ origin: doc.origin, locator: doc.locator, kind, detail: e.message });
      }
    }
  }
  ctx.logger.info('existing SBOM discovery', {
    targetId: target.id,
    documents: documents.length,
    byOrigin: Object.fromEntries(['repo-file', 'release-asset', 'github-dependency-graph'].map((o) => [o, documents.filter((d) => d.origin === o).length])),
    notes: notes.length,
  });
  return { documents, notes };
}

// ---------------------------------------------------------------- comparison with our inventory

/** Identity of a package across SBOMs: ecosystem + normalised name, else purl type/namespace/name, else CPE vendor:product. */
export function packageIdentity(a: Pick<Asset, 'ecosystem' | 'name' | 'purl' | 'cpe'>): string | null {
  if (a.ecosystem && a.ecosystem !== 'generic') return `${a.ecosystem}:${normalizeEcosystemName(a.ecosystem as Ecosystem, a.name)}`;
  if (a.purl) {
    const m = /^pkg:([^/]+)\/([^@?#]+)/.exec(a.purl);
    if (m) return `purl:${m[1]!.toLowerCase()}/${m[2]!.toLowerCase()}`;
  }
  if (a.cpe) {
    const p = a.cpe.split(':');
    if (p.length > 5) return `cpe:${p[3]}:${p[4]}`.toLowerCase();
  }
  return null;
}

export interface ExternalPackage {
  identity: string;
  name: string;
  ecosystem?: string;
  purl?: string;
  /** Their exact version, when they state one. */
  version?: string;
  /** Origins (and locators) listing it. */
  seenIn: { origin: ExistingSbomOrigin; locator: string }[];
}

export interface ExistingSbomComparison {
  targetId: string;
  ourSbomId: string;
  sources: { origin: ExistingSbomOrigin; locator: string; format: UploadedSbomFormat; components: number }[];
  /** Distinct packages (identity) per side and in both. */
  counts: { ours: number; theirs: number; both: number; onlyTheirs: number; onlyOurs: number; versionDiffers: number };
  onlyTheirs: ExternalPackage[];
  versionDiffers: (ExternalPackage & { ourVersions: string[] })[];
}

/** WP-129-shaped learning item (cause classes from that brief); proposed contract type, see the WP-133 PR. */
export interface ExistingSbomLearningItem {
  source: 'existing-sbom';
  cause: 'package-missing' | 'version-differs';
  targetId: string;
  identity: string;
  name: string;
  ecosystem?: string;
  purl?: string;
  theirVersion?: string;
  ourVersions?: string[];
  evidence: { origin: ExistingSbomOrigin; locator: string }[];
}

export function compareWithExisting(ours: Sbom, documents: readonly ExistingSbomDocument[]): ExistingSbomComparison {
  const ourVersions = new Map<string, { exact: Set<string>; inexact: boolean }>();
  for (const a of ours.components) {
    const id = packageIdentity(a);
    if (!id) continue;
    const e = ourVersions.get(id) ?? { exact: new Set<string>(), inexact: false };
    if ((a.versionStatus ?? 'exact') === 'exact') e.exact.add(a.version);
    else e.inexact = true;
    ourVersions.set(id, e);
  }
  const theirs = new Map<string, Map<string, ExternalPackage>>(); // identity -> version|'' -> package
  for (const d of [...documents].sort((a, b) => cmp(a.origin, b.origin) || cmp(a.locator, b.locator))) {
    for (const a of d.sbom.components) {
      const id = packageIdentity(a);
      if (!id) continue;
      const version = (a.versionStatus ?? 'exact') === 'exact' && a.version ? a.version : undefined;
      const byVersion = theirs.get(id) ?? new Map<string, ExternalPackage>();
      const p = byVersion.get(version ?? '') ?? { identity: id, name: a.name, ...(a.ecosystem ? { ecosystem: a.ecosystem } : {}), ...(a.purl ? { purl: a.purl } : {}), ...(version ? { version } : {}), seenIn: [] };
      if (!p.seenIn.some((s) => s.origin === d.origin && s.locator === d.locator)) p.seenIn.push({ origin: d.origin, locator: d.locator });
      byVersion.set(version ?? '', p);
      theirs.set(id, byVersion);
    }
  }
  const onlyTheirs: ExternalPackage[] = [];
  const versionDiffers: ExistingSbomComparison['versionDiffers'] = [];
  let both = 0;
  for (const [id, byVersion] of [...theirs.entries()].sort(([a], [b]) => cmp(a, b))) {
    const o = ourVersions.get(id);
    const pkgs = [...byVersion.values()].sort((a, b) => cmp(a.version ?? '', b.version ?? ''));
    if (!o) {
      onlyTheirs.push(...pkgs);
      continue;
    }
    both++;
    // Our side unsure (range/unknown) or theirs without a version: no version claim either way.
    if (o.inexact) continue;
    for (const p of pkgs) if (p.version && !o.exact.has(p.version)) versionDiffers.push({ ...p, ourVersions: [...o.exact].sort(cmp) });
  }
  return {
    targetId: ours.targetId,
    ourSbomId: ours.id,
    sources: documents.map((d) => ({ origin: d.origin, locator: d.locator, format: d.format, components: d.sbom.components.length })).sort((a, b) => cmp(a.origin, b.origin) || cmp(a.locator, b.locator)),
    counts: { ours: ourVersions.size, theirs: theirs.size, both, onlyTheirs: theirs.size - both, onlyOurs: ourVersions.size - both, versionDiffers: versionDiffers.length },
    onlyTheirs,
    versionDiffers,
  };
}

export function learningItemsOf(c: ExistingSbomComparison): ExistingSbomLearningItem[] {
  const base = (p: ExternalPackage) => ({
    source: 'existing-sbom' as const,
    targetId: c.targetId,
    identity: p.identity,
    name: p.name,
    ...(p.ecosystem ? { ecosystem: p.ecosystem } : {}),
    ...(p.purl ? { purl: p.purl } : {}),
    ...(p.version ? { theirVersion: p.version } : {}),
    evidence: p.seenIn,
  });
  return [
    ...c.onlyTheirs.map((p) => ({ ...base(p), cause: 'package-missing' as const })),
    ...c.versionDiffers.map((p) => ({ ...base(p), cause: 'version-differs' as const, ourVersions: p.ourVersions })),
  ];
}

/** The shape @cvecatcher/comply's CRA SBOM evidence takes (`ExternalSbomEvidence`). */
export function externalEvidenceOf(c: ExistingSbomComparison): {
  sources: { origin: string; locator: string; components: number }[];
  onlyInExternal: { name: string; version?: string; ecosystem?: string; purl?: string; origins: string[] }[];
} {
  return {
    sources: c.sources.map(({ origin, locator, components }) => ({ origin, locator, components })),
    onlyInExternal: c.onlyTheirs.map((p) => ({
      name: p.name,
      ...(p.version ? { version: p.version } : {}),
      ...(p.ecosystem ? { ecosystem: p.ecosystem } : {}),
      ...(p.purl ? { purl: p.purl } : {}),
      origins: [...new Set(p.seenIn.map((s) => s.origin))].sort(cmp),
    })),
  };
}
