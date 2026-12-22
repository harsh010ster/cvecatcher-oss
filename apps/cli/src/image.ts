/**
 * `cvecatcher scan --image <ref>`, the image counterpart of scan.ts (same advisory plane, matcher, scorer and
 * report shape), deterministic core only:
 *
 *   syft (SyftImageSource, pinned SYFT_VERSION, registry pull, no Docker daemon)
 *   -> OSV dumps: one per language ecosystem + the distro-wide dumps the image's releases need (osvDumpsForAssets),
 *      filtered to the image's binary AND source package names (assetPackageKeys)
 *   -> candidate advisories (the worker's lookup: collectCandidateAdvisories / candidateAdvisoryQueries)
 *   -> DefaultMatcher -> DefaultScorer
 *   -> fixes: OS packages from the distro's own advisory data (the `fixed` event for the image's release; no network),
 *      language packages from the registries (Watch adapters, as scan.ts, only with checkFixes)
 *   -> fixStatus lane (contracts v0.5): every OS finding is 'released' or 'not-released' ("affected, no fix yet").
 *
 * Kept separate from scan.ts (WP-64 owns it this wave): only its exported helpers (toFinding, unknownPurlType) are
 * reused. The advisory database layout and import-state file are the same as scan.ts, so `scan <path>` and
 * `scan --image` can share one `--db`.
 */
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  ECOSYSTEM_INFO, ECOSYSTEMS, ecosystemOfOsvName, osvNameOf,
  type Advisory, type Asset, type Bump, type CommandRunner, type CoverageGap, type Ecosystem, type EcosystemAdapter, type FixCandidate,
  type HttpClient, type MatchCandidate, type Target, type TenantContext, type VersionScheme,
} from '@cvecatcher/contracts';
import { InMemoryTeamRepository } from '@cvecatcher/contracts/fakes';
import {
  ADVISORY_PLANE_MIGRATIONS_DIR, PgAdvisoryStore, assetPackageKeys, importOsvBulk, osvDumpsForAssets, packageKey,
} from '@cvecatcher/advisory-plane';
import { DEFAULT_IMAGE_PLATFORM, SYFT_VERSION, SyftImageSource, findOnPath, sbomToCycloneDx } from '@cvecatcher/inventory';
import {
  DefaultMatcher, DefaultScorer, GenericVersionScheme, assessCoverage, collectCandidateAdvisories, createSchemeRegistry, formatCoverage,
  isKernelHeaders, isOsEcosystem, memoizeScheme, memoizeSchemeRegistry, normalizeDistro, osSourcePackage, priorityFactors, purlQualifiers,
  type AdvisoryQuery,
} from '@cvecatcher/matching';
import { createEcosystemAdapters } from '@cvecatcher/ecosystems';
import { DefaultOwnershipResolver } from '@cvecatcher/ownership';
import { FetchHttpClient, JsonLogger, NodeCommandRunner, createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { CachingHttpClient, lookupFixes, withVersionCache } from './fixes.js';
import {
  DEFAULT_MAX_ADVISORY_AGE_HOURS, OfflineHttpClient, dumpFreshnessOptions, loadEnrichments, logRetry, osvImportReport, readImportState, sortAdvisoryData,
  toFinding, unknownPurlType, type AdvisoryDataAge, type AdvisoryFreshness, type ScanFinding, type ScanResult,
} from './scan.js';

export interface ImageScanOptions {
  /** Image reference, e.g. "nginx:1.25.3" or "nginx@sha256:..." (a digest pins what is scanned). */
  image: string;
  /** Display name (default: the reference). */
  name?: string;
  /** Persistent advisory database directory (PGlite); shareable with `scan <path>`. */
  dbDir: string;
  internetFacing: boolean;
  environment: Target['environment'];
  /**
   * Registry fix lookups for language packages inside the image (Watch adapters). OS packages always get their fix
   * from the distro advisory (no lookup needed), and with it their fixStatus.
   */
  checkFixes: boolean;
  /** --refresh: refresh KEV/EPSS and revalidate every cached OSV dump, whatever their age. */
  refreshEnrichment: boolean;
  /** Maximum advisory data age in hours before a refresh (default 24); see ScanOptions. */
  maxAdvisoryAgeHours?: number;
  /** Never use the network for advisory data (syft still pulls the image unless it is local). */
  offline?: boolean;
  /** OCI platform (default linux/amd64). */
  platform?: string;
  /** Also write the SBOM (CycloneDX 1.6 JSON) here. */
  sbomOut?: string;
  log: (msg: string) => void;
  deps?: ImageScanDeps;
}

export interface ImageScanDeps {
  http?: HttpClient;
  /** Runs syft (and unzip for the OSV dumps). Tests replay recorded syft JSON through a scripted runner. */
  runner?: CommandRunner;
  now?: () => Date;
  /** syft binary (default "syft" on PATH; the pinned version is SYFT_VERSION). */
  syftBin?: string;
  /** PATH searched for syft before running it (default process.env.PATH). Only checked with the real runner (no `runner` injected) or when set. */
  path?: string;
  /** Registry fix lookups in flight (default 8). */
  fixConcurrency?: number;
}

/** OSV ecosystem name for every language ecosystem with a default dump (same table as scan.ts). */
const OSV_NAME: Partial<Record<Ecosystem, string>> = Object.fromEntries(
  ECOSYSTEMS.filter((e) => ECOSYSTEM_INFO[e].osvBackfillDefault).map((e) => [e, osvNameOf(e)!]),
);

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** How to install the pinned syft. */
export const SYFT_INSTALL_HINT = `curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin v${SYFT_VERSION}`;

/** `scan --image` needs syft and it is not installed. main.ts exits with EXIT_TOOL_MISSING (3). */
export class SyftNotInstalledError extends Error {
  constructor(bin: string) {
    super(`syft is required for scan --image but ${bin} was not found on PATH; install syft ${SYFT_VERSION}: ${SYFT_INSTALL_HINT}`);
    this.name = 'SyftNotInstalledError';
  }
}

/** Throws SyftNotInstalledError when `bin` is not on PATH (before any image is pulled or the database opened). */
export function ensureSyftInstalled(bin = 'syft', path = process.env.PATH ?? ''): void {
  if (!findOnPath(bin, path)) throw new SyftNotInstalledError(bin);
}

export async function scanImage(o: ImageScanOptions): Promise<ScanResult> {
  const t0 = Date.now();
  const timings: Record<string, number> = {};
  const lap = (k: string, since: number) => (timings[k] = Date.now() - since);
  const logger = new JsonLogger({ app: 'cvecatcher-cli' }, undefined, () => {});
  const ctx: TenantContext = { tenantId: 'local', region: 'eu', logger };
  if (!o.deps?.runner || o.deps.path !== undefined) ensureSyftInstalled(o.deps?.syftBin ?? 'syft', o.deps?.path ?? process.env.PATH ?? '');
  const rawHttp = o.offline ? new OfflineHttpClient() : (o.deps?.http ?? new FetchHttpClient({ onRetry: logRetry(o.log) }));
  const http = new CachingHttpClient(rawHttp);
  const runner = o.deps?.runner ?? new NodeCommandRunner();
  const clock = { now: o.deps?.now ?? (() => new Date()) };
  const freshness: AdvisoryFreshness = { maxAgeHours: o.maxAdvisoryAgeHours ?? DEFAULT_MAX_ADVISORY_AGE_HOURS, offline: !!o.offline, refresh: o.refreshEnrichment, now: clock.now };
  const advisoryData: AdvisoryDataAge[] = [];
  const runAt = clock.now().toISOString();
  const name = o.name ?? o.image;
  const target: Target = { id: 'local-target', tenantId: 'local', kind: 'image', ref: o.image, internetFacing: o.internetFacing, environment: o.environment };

  const dbReady = openAdvisoryDb(o.dbDir);
  dbReady.catch(() => undefined); // surfaced where it is awaited

  // 1. Inventory: syft over the image, straight from the registry.
  let t = Date.now();
  const platform = o.platform ?? DEFAULT_IMAGE_PLATFORM;
  o.log(`Generating SBOM for ${o.image} (${platform}) with syft ${SYFT_VERSION} ...`);
  const sbom = await new SyftImageSource({ runner, clock, platform, ...(o.deps?.syftBin ? { bin: o.deps.syftBin } : {}) })
    .generateSbom(ctx, target)
    .catch(async (e: unknown) => {
      await dbReady.then((d) => d.close(), () => undefined);
      throw e;
    });
  for (const g of sbom.coverageGaps ?? []) o.log(`  coverage gap: ${g}`);
  if (o.sbomOut) await writeFile(o.sbomOut, JSON.stringify(sbomToCycloneDx(sbom, target), null, 2));
  lap('sbom', t);
  const byEco: Record<string, number> = {};
  const unknownByPurlType: Record<string, number> = {};
  for (const c of sbom.components) {
    byEco[c.ecosystem ?? 'unknown'] = (byEco[c.ecosystem ?? 'unknown'] ?? 0) + 1;
    if (!c.ecosystem) { const p = unknownPurlType(c); unknownByPurlType[p] = (unknownByPurlType[p] ?? 0) + 1; }
  }
  o.log(`SBOM: ${sbom.components.length} components ${JSON.stringify(sortedRecord(byEco))}, image ${sbom.sourceRevision}`);

  // 2. Advisory plane.
  t = Date.now();
  const db: Db = await dbReady;
  const store = new PgAdvisoryStore(db);
  const parseSchemes = memoizeSchemeRegistry(createSchemeRegistry());
  const osPlan = osvDumpsForAssets(sbom.components);
  const languageDumps = Object.keys(byEco).map((e) => OSV_NAME[e as Ecosystem]).filter((x): x is string => !!x).sort(cmp);
  const wanted = [...languageDumps, ...osPlan.dumps];
  const assessed = assessCoverage(sbom.components, (e) => parseSchemes.has(e), { cpeMatching: false });
  const gaps: CoverageGap[] = [...(sbom.gaps ?? []), ...assessed.gaps];
  const coverageGaps = [...(sbom.coverageGaps ?? []), ...assessed.lines];
  for (const g of assessed.lines) o.log(`  coverage gap: ${g}`);
  o.log(`  coverage: ${formatCoverage(assessed.summary)}`);
  // syft's converter already names OS packages of an unsupported release; only add what it did not say.
  for (const u of osPlan.unsupported) {
    const gap = `${u.count} ${u.label} OS packages were not checked: no advisory source for this distro release`;
    if (!coverageGaps.includes(gap)) coverageGaps.push(gap);
    if (!gaps.some((g) => g.detail === gap)) gaps.push({ kind: 'advisory-source-unavailable', count: u.count, detail: gap });
  }
  let importedAny = false;
  let importDigests: Record<string, string> = {};
  let advised: { ecosystems: Set<Ecosystem>; keys: Set<string> } | null = null;
  const packageFilter = new Set(sbom.components.flatMap(assetPackageKeys));
  if (wanted.length) {
    o.log(`Importing OSV advisories for ${packageFilter.size} package names (${wanted.join(', ')}${osPlan.distros.length ? `; releases ${osPlan.distros.map((d) => `${d.name} ${d.version}`).join(', ')}` : ''}) ...`);
    const res = await importOsvBulk({
      ecosystems: wanted, store, runner, http: rawHttp, logger, packageFilter, mirrorDir: join(o.dbDir, '..', 'osv-mirror'), cacheDownloads: true,
      ...(osPlan.distros.length ? { distros: osPlan.distros } : {}),
      unchangedDigests: (await readImportState(o.dbDir)).osvDigests, continueOnError: true, ...dumpFreshnessOptions(freshness),
    });
    for (const r of res.ecosystems) o.log(`  ${r.ecosystem}: ${r.imported} relevant advisories (of ${r.records} in the dump)`);
    // A distro dump failing costs that distro's OS packages; count them by the plan's releases.
    const report = osvImportReport(res, freshness, (osvEco) => {
      const eco = ecosystemOfOsvName(osvEco);
      return eco ? (byEco[eco] ?? 0) : sbom.components.filter((c) => c.ecosystem && isOsEcosystem(c.ecosystem)).length;
    });
    for (const n of report.notes) o.log(`  ${n}`);
    for (const g of report.gaps) {
      coverageGaps.push(g.detail);
      gaps.push(g);
      o.log(`  coverage gap: ${g.detail}`);
    }
    advisoryData.push(...report.data);
    importDigests = Object.fromEntries(res.ecosystems.map((r) => [r.ecosystem, r.digest]));
    importedAny = res.ecosystems.some((r) => r.imported > 0 && !r.unchanged);
    // Only language ecosystems may skip queries: an OS dump's affectedPackages are per distro-wide dump.
    advised = {
      ecosystems: new Set((Object.keys(OSV_NAME) as Ecosystem[]).filter((e) => res.ecosystems.some((r) => r.ecosystem === OSV_NAME[e]))),
      keys: new Set(res.ecosystems.flatMap((r) => r.affectedPackages ?? [])),
    };
  }
  lap('backfill', t);
  t = Date.now();
  const enrichment = await loadEnrichments({ store, http, logger, dbDir: o.dbDir, importDigests, importedAny, freshness, log: o.log });
  for (const g of enrichment.gaps) {
    coverageGaps.push(g.detail);
    gaps.push(g);
    o.log(`  coverage gap: ${g.detail}`);
  }
  advisoryData.push(...enrichment.data);
  lap('enrichment', t);

  // 3. Matching.
  t = Date.now();
  const skip = (q: AdvisoryQuery) => 'ecosystem' in q && !!advised?.ecosystems.has(q.ecosystem) && !advised.keys.has(packageKey(q.ecosystem, q.packageName));
  const advisories = new Map<string, Advisory>((await collectCandidateAdvisories(store, sbom.components, { skip })).map((a) => [a.id, a]));
  const matcher = new DefaultMatcher({ schemes: parseSchemes, logger });
  const matches: MatchCandidate[] = matcher.match(sbom, [...advisories.values()]);
  lap('match', t);
  o.log(`Matched ${matches.length} (package, advisory) pairs from ${advisories.size} candidate advisories`);

  // 4. Fixes: distro advisories for OS packages, registries for language packages.
  t = Date.now();
  const scheme = (e: Ecosystem): VersionScheme => (parseSchemes.has(e) ? parseSchemes.get(e) : memoizeScheme(new GenericVersionScheme(e)));
  const fixes: (FixCandidate | null)[] = distroFixes(matches, advisories, scheme, runAt);
  const languageIdx = matches.map((m, i) => (m.asset.ecosystem && !isOsEcosystem(m.asset.ecosystem) ? i : -1)).filter((i) => i >= 0);
  if (o.checkFixes && languageIdx.length) {
    const adapters: Partial<Record<Ecosystem, EcosystemAdapter>> = createEcosystemAdapters({ http, scheme, logger });
    for (const eco of Object.keys(adapters) as Ecosystem[]) adapters[eco] = withVersionCache(adapters[eco]!);
    const found = await lookupFixes({
      matches: languageIdx.map((i) => matches[i]!), advisories, adapters, now: runAt, log: o.log, schemes: parseSchemes,
      ...(o.deps?.fixConcurrency ? { concurrency: o.deps.fixConcurrency } : {}),
    });
    languageIdx.forEach((i, k) => { fixes[i] = found[k] ?? null; });
  }
  lap('fixes', t);

  // 5. Ownership (an image has no CODEOWNERS: everything routes to the default team) and scoring.
  t = Date.now();
  const resolver = new DefaultOwnershipResolver([], new InMemoryTeamRepository('security-triage'));
  const scorer = new DefaultScorer();
  const findings: ScanFinding[] = [];
  for (const [i, m] of matches.entries()) {
    const adv = advisories.get(m.advisoryId)!;
    const owner = await resolver.resolve(ctx, m.asset, target);
    const priority = scorer.score(priorityFactors(adv, m.asset, target));
    const os = !!m.asset.ecosystem && isOsEcosystem(m.asset.ecosystem);
    findings.push(toFinding(adv, m.asset, owner, priority, fixes[i] ?? null, m.uncertain, os || o.checkFixes));
  }
  findings.sort((a, b) => b.priority.score - a.priority.score || cmp(a.asset.name, b.asset.name) || cmp(a.asset.version, b.asset.version) || cmp(a.advisoryId, b.advisoryId));
  lap('scoring', t);
  const notReleased = findings.filter((f) => f.fixStatus === 'not-released').length;
  if (notReleased) o.log(`  ${notReleased} findings have no fix released by the distro/registry yet (affected, tracked, not actionable)`);
  await db.close();
  timings.total = Date.now() - t0;
  return {
    target: name, sourceRevision: sbom.sourceRevision, generatedAt: sbom.generatedAt, components: sbom.components.length,
    componentsByEcosystem: sortedRecord(byEco), unknownByPurlType: sortedRecord(unknownByPurlType), coverageGaps, coverage: assessed.summary, gaps,
    findings, advisoryData: sortAdvisoryData(advisoryData), timingsMs: timings,
  };
}

// ---------------------------------------------------------------- distro fixes (pure)

/** The (name, version) pairs a distro advisory may use for an OS package: binary, then source package (as the matcher). */
export function osPackageIdentities(asset: Asset): { name: string; version: string }[] {
  const out = [{ name: asset.name, version: asset.version }];
  if (!asset.ecosystem || !isOsEcosystem(asset.ecosystem) || !asset.purl) return out;
  const q = purlQualifiers(asset.purl);
  const src = osSourcePackage(asset.ecosystem, q.get('upstream') ?? '', q.get('epoch'));
  if (src && src.name !== asset.name && !isKernelHeaders(asset.name, src.name)) out.push({ name: src.name, version: src.version ?? asset.version });
  return out;
}

/**
 * The versions the distro released that fix `advisory` for this OS package on the image's release, ascending: the
 * `fixed` events above the installed version, of the ranges naming the package (binary or source) for the same
 * distro release. Empty = no fix released yet ("affected, no fix" lane).
 */
export function distroFixedVersions(advisory: Advisory, asset: Asset, scheme: Pick<VersionScheme, 'compare'>): string[] {
  if (!asset.ecosystem || !isOsEcosystem(asset.ecosystem) || advisory.withdrawn) return [];
  const release = asset.distro ? normalizeDistro(asset.distro) : null;
  const ids = osPackageIdentities(asset);
  const safeCmp = (a: string, b: string): number | null => { try { return scheme.compare(a, b); } catch { return null; } };
  const out = new Set<string>();
  for (const aff of advisory.affected) {
    if (aff.ecosystem !== asset.ecosystem || !aff.packageName) continue;
    if (aff.distro && release) {
      const d = normalizeDistro(aff.distro);
      if (d.name !== release.name || d.version !== release.version) continue;
    }
    const id = ids.find((x) => x.name === aff.packageName);
    if (!id) continue;
    for (const r of aff.ranges) {
      if (r.type === 'GIT') continue;
      for (const ev of r.events) {
        if (!('fixed' in ev)) continue;
        const c = safeCmp(ev.fixed, id.version);
        if (c !== null && c > 0) out.add(ev.fixed);
      }
    }
  }
  return [...out].sort((a, b) => safeCmp(a, b) ?? cmp(a, b));
}

/** Bump size between two OS package versions, by their upstream part (epoch and distro revision stripped). */
export function osBump(current: string, target: string): Bump {
  const upstream = (v: string) => v.replace(/^\d+:/, '').replace(/-[^-]*$/, '').replace(/[~+].*$/, '');
  const nums = (v: string) => (upstream(v).match(/\d+/g) ?? []).map(Number);
  const [a, b] = [nums(current), nums(target)];
  if ((a[0] ?? 0) !== (b[0] ?? 0)) return 'major';
  if ((a[1] ?? 0) !== (b[1] ?? 0)) return 'minor';
  return 'patch';
}

/**
 * One FixCandidate per OS match (null for language matches and for "no fix released"): the lowest fixed version of
 * the advisory on the image's release. `remainingAdvisories` = the asset's other matched advisories that this target
 * does not fix (none of their fixed versions is <= target). withinConstraint is true: an image package has no
 * manifest constraint (the remediation is a base-image bump or a package upgrade in the Dockerfile).
 */
export function distroFixes(
  matches: readonly MatchCandidate[], advisories: ReadonlyMap<string, Advisory>, scheme: (e: Ecosystem) => Pick<VersionScheme, 'compare'>, foundAt: string,
): (FixCandidate | null)[] {
  const fixedOf = matches.map((m) => {
    const adv = advisories.get(m.advisoryId);
    return adv && m.asset.ecosystem && isOsEcosystem(m.asset.ecosystem) ? distroFixedVersions(adv, m.asset, scheme(m.asset.ecosystem)) : null;
  });
  const byAsset = new Map<string, number[]>();
  matches.forEach((m, i) => byAsset.set(m.asset.id, [...(byAsset.get(m.asset.id) ?? []), i]));
  return matches.map((m, i) => {
    const fixed = fixedOf[i];
    if (!fixed?.length) return null;
    const s = scheme(m.asset.ecosystem!);
    const target = fixed[0]!;
    const le = (x: string) => { try { return s.compare(x, target) <= 0; } catch { return false; } };
    const remaining = (byAsset.get(m.asset.id) ?? [])
      .filter((j) => j !== i && matches[j]!.advisoryId !== m.advisoryId && !(fixedOf[j] ?? []).some(le))
      .map((j) => matches[j]!.advisoryId);
    return {
      currentVersion: m.asset.version, targetVersion: target, bump: osBump(m.asset.version, target), fixedVersions: fixed,
      remainingAdvisories: [...new Set(remaining)].sort(cmp), withinConstraint: true, foundAt,
    };
  });
}

// ---------------------------------------------------------------- advisory DB (same layout as scan.ts)

async function openAdvisoryDb(dbDir: string): Promise<Db> {
  await mkdir(dbDir, { recursive: true });
  const db = await createPgliteDb(dbDir);
  await migrate(db, [ADVISORY_PLANE_MIGRATIONS_DIR]);
  return db;
}

// The import state (OSV digests, KEV/EPSS load times) is scan.ts's readImportState / saveImportState: one file per --db.

function sortedRecord(r: Record<string, number>): Record<string, number> {
  return Object.fromEntries(Object.entries(r).sort(([a], [b]) => cmp(a, b)));
}
