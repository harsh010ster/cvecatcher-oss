/**
 * In-process Detect + Watch over a local checkout, using the real packages:
 * cdxgen SBOM -> advisory store (OSV bulk backfill + KEV/EPSS) -> DefaultMatcher -> ownership -> DefaultScorer
 * -> ecosystem adapters for the minimal safe upgrade. No Temporal, no Slack, no AI: the deterministic core only.
 */
import { mkdir, readFile, readFile as readFileText } from 'node:fs/promises';
import { join, resolve as resolvePath, sep } from 'node:path';
import {
  ECOSYSTEM_INFO, ECOSYSTEMS, ecosystemOfOsvName, fixReleaseStatus, osvNameOf, type FixReleaseStatus, type CommandRunner, type HttpClient,
  type Advisory, type Asset, type AssetLocation, type CoverageGap, type Finding, type CoverageSummary, type Ecosystem, type EcosystemAdapter, type FixCandidate, type MatchCandidate,
  type OwnerMatch, type Priority, type Target, type TenantContext,
} from '@cvecatcher/contracts';
import { InMemoryTeamRepository } from '@cvecatcher/contracts/fakes';
import {
  ADVISORY_PLANE_MIGRATIONS_DIR, EpssFeed, KevFeed, PgAdvisoryStore, assetPackageKeys, importOsvBulk,
  osvDumpsForAssets, packageKey, tryBackfillEnrichments, type OsvBulkImportOptions, type OsvBulkImportResult,
} from '@cvecatcher/advisory-plane';
import { CdxgenNotInstalledError, CdxgenRepoSource, READER_FIRST_ECOSYSTEMS, findGradleBuilds, findPomFiles, globToRegExp, manifestSourcesFrom, parsePurl, sbomToCycloneDx, totalEstimate, withGapEstimates } from '@cvecatcher/inventory';
import { writeFile } from 'node:fs/promises';
import { DefaultMatcher, DefaultScorer, GenericVersionScheme, assessCoverage, collectCandidateAdvisories, createSchemeRegistry, formatCoverage, memoizeScheme, memoizeSchemeRegistry, priorityFactors, type AdvisoryQuery } from '@cvecatcher/matching';
import { createClojureProjectResolver, createEcosystemAdapters, createGradleProjectResolver, createMavenParentMetadata, createSbtProjectResolver } from '@cvecatcher/ecosystems';
import { createNpmParentMetadata, planRemediation, type PlannedFix, type WatchRemediationDeps } from '@cvecatcher/watch';
import { CodeownersSource, DefaultOwnershipResolver, OwnershipYamlSource, repoConfigProvider } from '@cvecatcher/ownership';
import { FetchHttpClient, JsonLogger, LocalCheckoutGitHubClient, NodeCommandRunner, createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import type { AdvisoryStore, Logger } from '@cvecatcher/contracts';
import { CachingHttpClient, declaredConstraints, lookupFixes, withVersionCache } from './fixes.js';
import { attachRecipes, knownFiles, type RecipeBuilder } from './recipes.js';


export interface ScanOptions {
  path: string;
  /** Display name, e.g. "acme/cvecatcher". */
  name: string;
  /** Persistent advisory database directory (PGlite). */
  dbDir: string;
  internetFacing: boolean;
  environment: Target['environment'];
  /** Look up fixed versions in the package registries (Watch). */
  checkFixes: boolean;
  /** --refresh: refresh KEV/EPSS and revalidate every cached OSV dump, whatever their age. */
  refreshEnrichment: boolean;
  /**
   * Advisory data older than this is refreshed (OSV dumps by conditional GET, KEV/EPSS reloaded). Default 24.
   * Data that could not be refreshed is used anyway and reported stale (advisoryData, coverage gap).
   */
  maxAdvisoryAgeHours?: number;
  /** Never use the network. Cached advisory data is used whatever its age (reported with its age). */
  offline?: boolean;
  /** Globs excluded from the SBOM (e.g. test fixtures). */
  exclude: string[];
  /**
   * WP-128 (--include-fixtures): also scan dependency files under test-fixture directories (fixtures, testdata,
   * golden, __snapshots__, ...). Default false: they are skipped and one coverage note says how many.
   */
  includeFixtures?: boolean;
  /** Resolve Gradle builds without lockfile statically via deps.dev / Maven Central (public coordinates only). */
  resolveTransitive: boolean;
  /**
   * Wave 6 C. 'reader-first' (default): npm, Cargo, RubyGems, Composer and Hex packages come only from cvecatcher's
   * own lockfile readers (verified on the golden corpus); cdxgen still runs for the other families (PyPI, NuGet, ...).
   * 'readers': cdxgen never runs; formats without a reader are named coverage gaps. 'cdxgen': the pre-Wave-6 path,
   * cdxgen for every family it supports, reconciled with the same readers.
   */
  inventory?: 'reader-first' | 'readers' | 'cdxgen';
  /** Also write the reconciled SBOM (CycloneDX 1.6 JSON) here: what was actually matched. */
  sbomOut?: string;
  log: (msg: string) => void;
  /** Injected runtime (tests); defaults to the real network, processes and clock. */
  deps?: ScanDeps;
}

export interface ScanDeps {
  http?: HttpClient;
  runner?: CommandRunner;
  now?: () => Date;
  /** Run cdxgen under the Node permission model (default true). */
  cdxgenSandbox?: boolean;
  /** cdxgen binary (default "cdxgen" on PATH). */
  cdxgenBin?: string;
  /** Fix lookups in flight (default 8). */
  fixConcurrency?: number;
  /** The FixRecipe builder (default: products/watch buildFixRecipe, see recipes.ts). */
  recipeBuilder?: RecipeBuilder;
}

export interface ScanFinding {
  advisoryId: string;
  aliases: string[];
  summary: string;
  malicious: boolean;
  kev: boolean;
  epss?: number;
  cvss?: number;
  priority: Priority;
  /**
   * Also where to fix it (contracts v0.11/v0.12 AssetLocation): `line` of a direct declaration in manifestPath,
   * `declaredIn` when another file declares it (manifestPath is a lockfile or the declaration is inherited),
   * `introducedBy` chains of a transitive package, and `scope` when known. Each is absent when unknown.
   */
  asset: {
    name: string; version: string; ecosystem?: Ecosystem; purl?: string; manifestPath?: string; direct: boolean;
    line?: number; declaredIn?: { path: string; line?: number }; introducedBy?: string[][]; scope?: AssetLocation['scope'];
  };
  owner: OwnerMatch;
  fix: FixCandidate | null;
  /** contracts v0.5: 'not-released' = no fix exists yet ("affected, no fix" lane: tracked, not actionable). */
  fixStatus?: FixReleaseStatus;
  /**
   * contracts v0.4 MatchCandidate.uncertain: the matcher could not decide this match exactly (unparseable bound,
   * version outside the scheme). Reported with the reason, never dropped.
   */
  uncertain?: string;
}

export interface ScanResult {
  target: string;
  sourceRevision: string;
  generatedAt: string;
  components: number;
  componentsByEcosystem: Record<string, number>;
  /** Components without an ecosystem, by purl type ("clojars", "github", ...; "cpe" for CPE-only). */
  unknownByPurlType: Record<string, number>;
  /** What the inventory could not see (never mistake an empty result for "not affected"). */
  coverageGaps: string[];
  /** contracts v0.5: how many components were actually checked, overall and per ecosystem / purl type. */
  coverage: CoverageSummary;
  /** contracts v0.5: the gaps the scan itself determined (unsupported types, no exact version, unreadable dumps), typed. */
  gaps: CoverageGap[];
  findings: ScanFinding[];
  /**
   * How old each advisory source behind this result is, sorted by source ("epss", "kev", "osv:<Ecosystem>").
   * fetchedAt: when it was last downloaded or revalidated (null: never loaded). stale: older than the maximum age.
   * Always set by scan() and scanImage().
   */
  advisoryData: AdvisoryDataAge[];
  timingsMs: Record<string, number>;
}

/** Age of one advisory source (ScanResult.advisoryData). */
export interface AdvisoryDataAge { source: string; fetchedAt: string | null; ageHours: number | null; stale: boolean }

/** What a purl type is, for components that map to no ecosystem (dogfood round 2: Clojure/Haskell/Swift shown as "GitHub Actions"). */
const PURL_TYPE_LABELS: Record<string, string> = {
  github: 'GitHub Actions', clojars: 'Clojure, Clojars', hackage: 'Haskell, Hackage', swift: 'SwiftPM', cocoapods: 'CocoaPods',
  pub: 'Dart/Flutter, Pub', cran: 'R, CRAN', nix: 'Nix', conan: 'C/C++, Conan', generic: 'no package registry', deb: 'Debian package',
  apk: 'Alpine package', rpm: 'RPM package', bitbucket: 'Bitbucket', hex: 'Hex', conda: 'Conda', cpe: 'identified by CPE only',
};

/** Purl type of a component without an ecosystem ("cpe" for CPE-only, "unknown" for neither). */
export function unknownPurlType(c: Pick<Asset, 'purl' | 'cpe'>): string {
  if (c.purl) {
    try {
      const p = parsePurl(c.purl);
      if (p) return p.type.toLowerCase();
    } catch { /* fall through */ }
    return /^pkg:([^/@?#]+)/i.exec(c.purl)?.[1]?.toLowerCase() ?? 'unknown';
  }
  return c.cpe ? 'cpe' : 'unknown';
}

/**
 * Components the scan cannot check (no advisory data for their ecosystem), one line per ecosystem, and for
 * components without an ecosystem one line per purl type ("176 pkg:clojars components (Clojure, Clojars) ...").
 */
export function unsupportedCoverage(byEco: Record<string, number>, unknownByPurlType: Record<string, number> = {}): string[] {
  const typed = Object.values(unknownByPurlType).reduce((n, x) => n + x, 0);
  const lines: [string, string][] = [];
  for (const [eco, n] of Object.entries(byEco)) {
    if (OSV_NAME[eco as Ecosystem]) continue;
    if (eco !== 'unknown') { lines.push([eco, `${n} ${eco} components were not checked: ${eco} advisories are not supported yet`]); continue; }
    // Components the caller did not break down by purl type.
    const rest = n - typed;
    if (rest > 0) lines.push(['~', `${rest} components of an unrecognised type were not checked`]);
  }
  for (const [type, n] of Object.entries(unknownByPurlType)) {
    if (n <= 0) continue;
    const label = PURL_TYPE_LABELS[type];
    const what = type === 'cpe' ? `${n} components identified by CPE only` : `${n} pkg:${type} components${label ? ` (${label})` : ''}`;
    lines.push([`pkg:${type}`, `${what} were not checked: no advisory source for this package type yet`]);
  }
  const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
  return lines.sort(([a], [b]) => cmp(a, b)).map(([, l]) => l);
}

/** OSV ecosystem name for each of our ecosystems the CLI can backfill. */
// From the ecosystem table (contracts v0.5): every language ecosystem with a default OSV dump.
const OSV_NAME: Partial<Record<Ecosystem, string>> = Object.fromEntries(
  ECOSYSTEMS.filter((e) => ECOSYSTEM_INFO[e].osvBackfillDefault).map((e) => [e, osvNameOf(e)!]),
);

export async function scan(o: ScanOptions): Promise<ScanResult> {
  const t0 = Date.now();
  const timings: Record<string, number> = {};
  const lap = (k: string, since: number) => (timings[k] = Date.now() - since);
  const logger = new JsonLogger({ app: 'cvecatcher-cli' }, undefined, () => {});
  const ctx: TenantContext = { tenantId: 'local', region: 'eu', logger };
  // Registry metadata (fix lookups, manifest resolution) is fetched once per URL per run; see CachingHttpClient.
  const rawHttp = o.offline ? new OfflineHttpClient() : (o.deps?.http ?? new FetchHttpClient({ onRetry: logRetry(o.log) }));
  const http = new CachingHttpClient(rawHttp);
  const runner = o.deps?.runner ?? new NodeCommandRunner();
  const repo = new LocalCheckoutGitHubClient({ [o.name]: o.path });
  const clock = { now: o.deps?.now ?? (() => new Date()) };
  const freshness: AdvisoryFreshness = { maxAgeHours: o.maxAdvisoryAgeHours ?? DEFAULT_MAX_ADVISORY_AGE_HOURS, offline: !!o.offline, refresh: o.refreshEnrichment, now: clock.now };
  // One timestamp for every fix of this run (FixCandidate.foundAt).
  const runAt = clock.now().toISOString();
  const target: Target = { id: 'local-target', tenantId: 'local', kind: 'repo', ref: o.name, internetFacing: o.internetFacing, environment: o.environment };

  // The advisory database opens while cdxgen runs (it is a separate process).
  const dbReady = openAdvisoryDb(o.dbDir);
  dbReady.catch(() => undefined); // surfaced where it is awaited

  // 1. Inventory: real cdxgen over the checkout.
  let t = Date.now();
  const mode = o.inventory ?? 'reader-first';
  const readersOnly: boolean | ReadonlySet<Ecosystem> = mode === 'readers' ? true : mode === 'reader-first' ? READER_FIRST_ECOSYSTEMS : false;
  o.log(`Generating SBOM for ${o.path} (${mode === 'readers' ? "cvecatcher's own readers only" : mode === 'reader-first' ? 'own lockfile readers, cdxgen for other ecosystems' : 'cdxgen + reconcile'}) ...`);
  // Memoized schemes (Wave 6 speed): matching and fix selection re-ask the same version questions many times.
  const parseSchemes = memoizeSchemeRegistry(createSchemeRegistry());
  // Wave 6: the same adapters as the worker (packages/ecosystems/src/stack.ts); oci has no strict scheme.
  const schemeOrGeneric = (reg: ReturnType<typeof createSchemeRegistry>) => (e: Ecosystem) => (reg.has(e) ? reg.get(e) : memoizeScheme(new GenericVersionScheme(e)));
  const manifestSources = manifestSourcesFrom(createEcosystemAdapters({ http, scheme: schemeOrGeneric(parseSchemes) }), { readersOnly });
  const mavenScheme = parseSchemes.get('maven');
  const gradleResolver = o.resolveTransitive ? createGradleProjectResolver({ http, compare: (a, b) => mavenScheme.compare(a, b), logger }) : undefined;
  // Sbt and Clojure builds use the same static resolution (never run) behind the same opt-in.
  const jvmDeps = { http, compare: (a: string, b: string) => mavenScheme.compare(a, b), logger };
  const sbtResolver = o.resolveTransitive ? createSbtProjectResolver(jvmDeps) : undefined;
  const clojureResolver = o.resolveTransitive ? createClojureProjectResolver(jvmDeps) : undefined;
  if (gradleResolver) {
    // Only say so when there is something to resolve (dogfood round 2: printed on sbt, Haskell and iOS repos).
    const excludeRes = o.exclude.map(globToRegExp);
    const excluded = (rel: string) => excludeRes.some((re) => re.test(rel));
    const [gradleBuilds, poms] = await Promise.all([findGradleBuilds(o.path, excluded), findPomFiles(o.path, excluded)]);
    const unlocked = gradleBuilds.filter((b) => !b.locked).length;
    if (unlocked) o.log(`  ${unlocked} Gradle build(s) without lockfile: resolving transitive dependencies via deps.dev (public coordinates only; --no-resolve-transitive to disable)`);
    if (poms.length) o.log(`  ${poms.length} pom.xml file(s): resolving parents, BOMs and transitive dependencies via deps.dev / Maven Central (public coordinates only; --no-resolve-transitive to disable)`);
  }
  const sbom = await new CdxgenRepoSource({
    github: repo, runner, clock, exclude: o.exclude, manifestSources, includeTestFixtures: o.includeFixtures === true, ...(gradleResolver ? { gradleResolver } : {}), ...(sbtResolver ? { sbtResolver } : {}), ...(clojureResolver ? { clojureResolver } : {}),
    ...(o.deps?.cdxgenSandbox === false ? { sandbox: false } : {}),
    ...(o.deps?.cdxgenBin ? { bin: o.deps.cdxgenBin } : {}),
    gapFixes: true, // Each gap carries a one-step fix hint
    ...(mode === 'readers' ? { cdxgen: false } : mode === 'reader-first' ? { readerEcosystems: READER_FIRST_ECOSYSTEMS } : {}),
  }).generateSbom(ctx, target).catch(async (e: unknown) => {
    await dbReady.then((d) => d.close(), () => undefined);
    throw e;
  });
  for (const g of sbom.coverageGaps ?? []) o.log(`  coverage gap: ${g}`);
  // How many packages the gaps may hide (the inventory attaches an estimate where one is supported).
  const hidden = totalEstimate(withGapEstimates(sbom.gaps ?? []));
  if (hidden.estimated) o.log(`  gaps may hide ~${hidden.min}-${hidden.max} packages (${hidden.estimated} estimated, ${hidden.unknown} of unknown size)`);
  if (o.sbomOut) await writeFile(o.sbomOut, JSON.stringify(sbomToCycloneDx(sbom, target), null, 2));
  const uncertain = sbom.components.filter((c) => c.versionStatus && c.versionStatus !== 'exact');
  if (uncertain.length) o.log(`  ${uncertain.length} components have no exact version (unpinned ranges / unresolved); they are listed, not matched`);
  lap('sbom', t);
  const byEco: Record<string, number> = {};
  const unknownByPurlType: Record<string, number> = {};
  for (const c of sbom.components) {
    byEco[c.ecosystem ?? 'unknown'] = (byEco[c.ecosystem ?? 'unknown'] ?? 0) + 1;
    if (!c.ecosystem) { const t = unknownPurlType(c); unknownByPurlType[t] = (unknownByPurlType[t] ?? 0) + 1; }
  }
  o.log(`SBOM: ${sbom.components.length} components ${JSON.stringify(byEco)}`);

  // 2. Advisory plane: persistent local DB, backfilled once per ecosystem in the SBOM.
  t = Date.now();
  const db: Db = await dbReady;
  const store = new PgAdvisoryStore(db);
  let importedAny = false;
  let importDigests: Record<string, string> = {};
  const advisoryData: AdvisoryDataAge[] = [];
  /** Package keys the imported advisories affect, for the ecosystems imported (others: unknown, query them all). */
  let advisedPackages: { ecosystems: Set<Ecosystem>; keys: Set<string> } | null = null;
  // OS packages: the distro-wide dumps their releases need; language ecosystems: one dump each.
  const osPlan = osvDumpsForAssets(sbom.components);
  const wanted = [...Object.keys(byEco).map((e) => OSV_NAME[e as Ecosystem]).filter((x): x is string => !!x), ...osPlan.dumps];
  // Never let "0 findings" hide components that were not checked at all (dogfood: jellyfin, plausible, monica:
  // hundreds of NuGet/Hex/Packagist components reported as clean).
  // One definition of "checked" for CLI and worker (packages/matching/src/coverage.ts). The CLI has no CPE lookup yet.
  const assessed = assessCoverage(sbom.components, (e) => parseSchemes.has(e), { cpeMatching: false });
  const gaps: CoverageGap[] = [...(sbom.gaps ?? []), ...assessed.gaps];
  const coverageGaps = [...(sbom.coverageGaps ?? []), ...assessed.lines];
  for (const g of assessed.lines) o.log(`  coverage gap: ${g}`);
  o.log(`  coverage: ${formatCoverage(assessed.summary)}`);
  // Import only advisories for packages in this SBOM (filtered locally; dumps cached after the first download).
  // Binary and source names for OS packages (Debian advisories are filed by source package).
  const packageFilter = new Set(sbom.components.flatMap(assetPackageKeys));
  if (wanted.length) {
    o.log(`Importing OSV advisories for ${packageFilter.size} packages (${wanted.join(', ')}); dumps are cached after the first download ...`);
    // Selections this database already holds (and enriched) are not re-written; see importOsvBulk unchangedDigests.
    // The dumps are streamed to disk by the uncached client (CachingHttpClient would hold a whole dump in memory).
    const res = await importOsvBulk({
      ecosystems: wanted, store, runner, http: rawHttp, logger, packageFilter, mirrorDir: join(o.dbDir, '..', 'osv-mirror'), cacheDownloads: true,
      ...(osPlan.distros.length ? { distros: osPlan.distros } : {}),
      unchangedDigests: (await readImportState(o.dbDir)).osvDigests, continueOnError: true, ...dumpFreshnessOptions(freshness),
    });
    for (const r of res.ecosystems) o.log(`  ${r.ecosystem}: ${r.imported} relevant advisories (of ${r.records} in the dump)`);
    // A dump that could not be read costs only its own ecosystem, and says so (never a silent "0 findings"); so does
    // a dump older than the maximum age that could not be refreshed.
    const report = osvImportReport(res, freshness, (osvEco) => { const eco = ecosystemOfOsvName(osvEco); return eco ? (byEco[eco] ?? 0) : 0; });
    for (const n of report.notes) o.log(`  ${n}`);
    for (const g of report.gaps) {
      coverageGaps.push(g.detail);
      gaps.push(g);
      o.log(`  coverage gap: ${g.detail}`);
    }
    advisoryData.push(...report.data);
    // OS packages of a release OSV has no dump for (or with an unknown release) are named, not silently skipped.
    for (const u of osPlan.unsupported) {
      const gap = `${u.count} ${u.label} OS packages were not checked: no advisory source for this distro release`;
      coverageGaps.push(gap);
      gaps.push({ kind: 'advisory-source-unavailable', count: u.count, detail: gap });
      o.log(`  coverage gap: ${gap}`);
    }
    importDigests = Object.fromEntries(res.ecosystems.map((r) => [r.ecosystem, r.digest]));
    importedAny = res.ecosystems.some((r) => r.imported > 0 && !r.unchanged);
    advisedPackages = {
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

  // 3. Matching: only the advisories that mention the SBOM's packages.
  t = Date.now();
  // Wave 6 B: the worker's lookup (packages/matching/src/candidates.ts): ecosystem, OS source package, CPE. A package no
  // imported advisory affects has nothing to find, so it is not queried (excalidraw: 1,000 of 1,750 lookups were empty).
  const skip = (q: AdvisoryQuery) => 'ecosystem' in q && !!advisedPackages?.ecosystems.has(q.ecosystem) && !advisedPackages.keys.has(packageKey(q.ecosystem, q.packageName));
  const candidatesAdv = new Map<string, Advisory>((await collectCandidateAdvisories(store, sbom.components, { skip })).map((a) => [a.id, a]));
  lap('match-query', t);
  t = Date.now();
  const schemes = parseSchemes;
  const matcher = new DefaultMatcher({ schemes, logger });
  const matches: MatchCandidate[] = matcher.match(sbom, [...candidatesAdv.values()]);
  lap('match', t);
  o.log(`Matched ${matches.length} (asset, advisory) pairs from ${candidatesAdv.size} candidate advisories`);
  const uncertainMatches = matches.filter((m) => m.uncertain).length;
  if (uncertainMatches) o.log(`  ${uncertainMatches} of them are uncertain (the version could not be compared exactly); they are reported with the reason, not dropped`);

  // 4. Ownership (CODEOWNERS + ownership.yaml from the checkout) and scoring.
  const teams = new InMemoryTeamRepository('security-triage');
  const config = repoConfigProvider({ github: repo, repo: o.name, cacheTtlMs: 0 });
  const resolver = new DefaultOwnershipResolver([new CodeownersSource({ github: repo, config, cacheTtlMs: 0 }), new OwnershipYamlSource({ config })], teams);
  const scorer = new DefaultScorer();

  // 5. Watch: minimal safe upgrade from the registries.
  const adapters: Partial<Record<Ecosystem, EcosystemAdapter>> = createEcosystemAdapters({ http, scheme: schemeOrGeneric(schemes), logger });
  // Each package's version list is parsed once per run, whichever adapter.
  for (const eco of Object.keys(adapters) as Ecosystem[]) adapters[eco] = withVersionCache(adapters[eco]!);

  t = Date.now();
  const readRepoFile = async (rel: string) => {
    const full = resolvePath(o.path, rel);
    if (!full.startsWith(resolvePath(o.path) + sep)) return null; // never outside the checkout
    return readFileText(full, 'utf8').catch(() => null);
  };
  // The constraint each direct dependency's manifest declares, so the minimal safe upgrade prefers a version
  // the project already allows and `withinConstraint` is real (it used to be "no constraint known" for every fix).
  // Every component (not only matched ones) so workspace members' manifests are known for the root-lockfile fallback.
  const constraintFor = o.checkFixes ? await declaredConstraints({ assets: sbom.components, adapters, readFile: readRepoFile, log: o.log }) : undefined;
  const fixes: (FixCandidate | null)[] = o.checkFixes
    ? await lookupFixes({ matches, advisories: candidatesAdv, adapters, now: runAt, log: o.log, ...(constraintFor ? { constraintFor, constraintAmbiguous: constraintFor.ambiguous } : {}), schemes, ...(o.deps?.fixConcurrency ? { concurrency: o.deps.fixConcurrency } : {}) })
    : matches.map(() => null);
  // Wave 6 B: the worker's remediation planner (Watch planRemediation, WP-40) for transitive npm findings, so the CLI
  // proposes the same parent bump the worker would ("bump vitest to 4.1.12" instead of "no direct fix").
  if (o.checkFixes) {
    const npmMeta = createNpmParentMetadata(http);
    const mavenAdapter = adapters.maven;
    const mavenMeta = mavenAdapter ? createMavenParentMetadata({ http, compare: (a, b) => parseSchemes.get('maven').compare(a, b), logger, versions: (n) => mavenAdapter.listVersions(n) }) : undefined;
    const remediation: WatchRemediationDeps = { schemes: parseSchemes, metadata: (e) => (e === 'npm' ? npmMeta : e === 'maven' ? mavenMeta : undefined) };
    const planned = new Map<string, Promise<FixCandidate | null>>();
    for (let i = 0; i < matches.length; i++) {
      const m = matches[i]!;
      const adv = candidatesAdv.get(m.advisoryId);
      // Transitive npm and Maven findings get a parent bump.
      const adapter = m.asset.ecosystem === 'npm' ? adapters.npm : m.asset.ecosystem === 'maven' ? adapters.maven : undefined;
      if (m.asset.location.direct || !adv || !adapter) continue;
      const key = `${m.asset.location.manifestPath ?? ''}\0${m.asset.name}@${m.asset.version}\0${adv.id}`;
      if (!planned.has(key)) {
        const finding = { id: key, tenantId: 'local', advisoryId: adv.id, aliases: adv.aliases, asset: m.asset, targetRef: o.name, state: 'AFFECTED', createdAt: runAt, updatedAt: runAt } as unknown as Finding;
        planned.set(key, planRemediation({ finding, advisory: adv, adapter, advisories: store, fix: fixes[i] ?? null, now: runAt, readFile: readRepoFile, log: logger }, remediation)
          .catch((e: unknown) => { o.log(`  parent-bump planning failed for ${m.asset.name}@${m.asset.version}: ${(e as Error).message}`); return fixes[i] ?? null; }));
      }
      fixes[i] = await planned.get(key)!;
    }
    // A parent bump whose target needs a co-installed package moved too (real PR #51: vitest 4 needs vite >= 6).
    // The note rides on the fix (`coUpgrades`, in the JSON report); say it once per parent bump here as well.
    const notes = new Set<string>();
    for (const f of fixes) for (const c of (f as PlannedFix | null)?.coUpgrades ?? []) notes.add(`  ${f!.parent?.name ?? '?'} -> ${f!.parent?.targetVersion ?? '?'}: ${c.note}`);
    for (const n of [...notes].sort()) o.log(n);
    // How to apply each fix (file, line, command), free on every plan; Watch's own builder.
    const recipes = await attachRecipes({
      assets: matches.map((m) => m.asset), fixes, adapters, read: readRepoFile, files: knownFiles(sbom.components),
      ...(o.deps?.recipeBuilder ? { build: o.deps.recipeBuilder } : {}), log: o.log,
    });
    if (recipes) o.log(`  ${recipes} fixes come with a ready-to-run recipe`);
  }
  lap('fixes', t);
  if (o.checkFixes) o.log(`Fix lookups for ${matches.length} matches: ${http.requests} HTTP requests in this run so far`);
  t = Date.now();
  const findings: ScanFinding[] = [];
  for (const [i, m] of matches.entries()) {
    const adv = candidatesAdv.get(m.advisoryId)!;
    const owner = await resolver.resolve(ctx, m.asset, target);
    const priority = scorer.score(priorityFactors(adv, m.asset, target));
    findings.push(toFinding(adv, m.asset, owner, priority, fixes[i] ?? null, m.uncertain, o.checkFixes));
  }
  lap('ownership', t);
  findings.sort((a, b) => b.priority.score - a.priority.score || a.asset.name.localeCompare(b.asset.name) || a.advisoryId.localeCompare(b.advisoryId));
  await db.close();
  timings.total = Date.now() - t0;
  return { target: o.name, sourceRevision: sbom.sourceRevision, generatedAt: sbom.generatedAt, components: sbom.components.length, componentsByEcosystem: byEco, unknownByPurlType: sortedRecord(unknownByPurlType), coverageGaps, coverage: assessed.summary, gaps, findings, advisoryData: sortAdvisoryData(advisoryData), timingsMs: timings };
}

async function openAdvisoryDb(dbDir: string): Promise<Db> {
  await mkdir(dbDir, { recursive: true });
  const db = await createPgliteDb(dbDir);
  await migrate(db, [ADVISORY_PLANE_MIGRATIONS_DIR]);
  return db;
}

/**
 * Per-database record of the OSV selections whose KEV/EPSS enrichment completed ({ecosystem: digest}). A warm scan
 * that selects the same advisories neither re-writes them nor re-downloads KEV/EPSS. Missing state = import all.
 */
const importStatePath = (dbDir: string) => join(dbDir, 'cvecatcher-import-state.json');

/** Per-database import state (shared by `scan <path>` and `scan --image`). WP-85: `enrichedAt` per enrichment feed. */
export interface ImportState { osvDigests: Record<string, string>; enrichedAt: Record<string, string> }

export async function readImportState(dbDir: string): Promise<ImportState> {
  try {
    const raw = JSON.parse(await readFile(importStatePath(dbDir), 'utf8')) as Partial<ImportState>;
    return { osvDigests: raw.osvDigests ?? {}, enrichedAt: raw.enrichedAt ?? {} };
  } catch {
    return { osvDigests: {}, enrichedAt: {} };
  }
}

/** Records the digests enriched by this run and when each feed was loaded (merged with earlier state). */
export async function saveImportState(dbDir: string, update: Partial<ImportState>): Promise<void> {
  const cur = await readImportState(dbDir);
  const next: ImportState = { osvDigests: { ...cur.osvDigests, ...update.osvDigests }, enrichedAt: { ...cur.enrichedAt, ...update.enrichedAt } };
  await writeFile(importStatePath(dbDir), JSON.stringify(next, null, 2));
}

// ---------------------------------------------------------------- WP-85: advisory freshness, feed failures, offline

export const DEFAULT_MAX_ADVISORY_AGE_HOURS = 24;

export interface AdvisoryFreshness {
  /** Data older than this is refreshed; when that fails (or offline) it is used and reported stale. */
  maxAgeHours: number;
  offline: boolean;
  /** --refresh: refresh everything now. */
  refresh: boolean;
  now: () => Date;
}

/** importOsvBulk options for the CLI's freshness policy. */
export function dumpFreshnessOptions(f: AdvisoryFreshness): Pick<OsvBulkImportOptions, 'maxAgeMs' | 'refresh' | 'offline' | 'now'> {
  return { maxAgeMs: f.maxAgeHours * 3_600_000, refresh: f.refresh, offline: f.offline, now: f.now };
}

const hours = (h: number | null) => (h === null ? '?' : `${h} h`);

/**
 * Coverage gaps, log notes and advisoryData for an OSV import: an unreadable dump costs its ecosystem (named with the
 * error); a dump past the maximum age that could not be refreshed is used and named stale.
 * `countFor`: components the dump's ecosystem covers.
 */
export function osvImportReport(res: OsvBulkImportResult, f: AdvisoryFreshness, countFor: (osvEcosystem: string) => number): { gaps: CoverageGap[]; notes: string[]; data: AdvisoryDataAge[] } {
  const gaps: CoverageGap[] = [];
  const notes: string[] = [];
  const data: AdvisoryDataAge[] = [];
  for (const failure of res.failed) {
    const eco = ecosystemOfOsvName(failure.ecosystem);
    const n = countFor(failure.ecosystem);
    const detail = `${n} ${eco ? ECOSYSTEM_INFO[eco].label : failure.ecosystem} components were not checked: the OSV ${failure.ecosystem} advisory dump could not be read (${failure.reason})`;
    gaps.push({ kind: 'advisory-source-unavailable', ...(eco ? { ecosystem: eco } : {}), count: n, detail });
    data.push({ source: `osv:${failure.ecosystem}`, fetchedAt: null, ageHours: null, stale: true });
  }
  for (const r of res.ecosystems) {
    const fr = r.freshness;
    if (!fr) continue;
    data.push({ source: `osv:${r.ecosystem}`, fetchedAt: fr.fetchedAt, ageHours: fr.ageHours, stale: fr.stale });
    if (f.offline) notes.push(`offline: OSV ${r.ecosystem} advisory data is ${hours(fr.ageHours)} old`);
    else if (fr.refreshError && !fr.stale) notes.push(`OSV ${r.ecosystem} dump refresh failed (${fr.refreshError}); using the cached dump (${hours(fr.ageHours)} old)`);
    if (fr.stale) {
      const eco = ecosystemOfOsvName(r.ecosystem);
      const n = countFor(r.ecosystem);
      const why = f.offline ? 'offline, not refreshed' : fr.refreshError ? `refresh failed: ${fr.refreshError}` : 'not refreshed';
      const detail = `${n} ${eco ? ECOSYSTEM_INFO[eco].label : r.ecosystem} components were checked against stale OSV ${r.ecosystem} advisory data, ${hours(fr.ageHours)} old (maximum ${f.maxAgeHours} h; ${why}): advisories published since are missing`;
      gaps.push({ kind: 'advisory-source-unavailable', ...(eco ? { ecosystem: eco } : {}), count: n, detail });
    }
  }
  return { gaps, notes, data };
}

const ENRICHMENT_FEEDS = [
  { key: 'kev', label: 'CISA KEV', what: 'known-exploited flags' },
  { key: 'epss', label: 'FIRST EPSS', what: 'exploit probability scores' },
] as const;

/**
 * KEV/EPSS: (re)loaded when new advisories were imported, on --refresh, when never loaded, or when older than the
 * maximum age (never offline). A failing feed is a named coverage gap, never an abort: the scan continues with the
 * enrichments it has, and the next run tries again (the feed's cursor and the import digests are not saved).
 */
export async function loadEnrichments(a: {
  store: AdvisoryStore; http: HttpClient; logger: Logger; dbDir: string; importDigests: Record<string, string>; importedAny: boolean;
  freshness: AdvisoryFreshness; log: (m: string) => void;
}): Promise<{ gaps: CoverageGap[]; data: AdvisoryDataAge[] }> {
  const f = a.freshness;
  const now = f.now();
  const maxMs = f.maxAgeHours * 3_600_000;
  const state = await readImportState(a.dbDir);
  const enrichedAt = { ...state.enrichedAt };
  const ageMs = (k: string) => (enrichedAt[k] ? Math.max(0, now.getTime() - Date.parse(enrichedAt[k]!)) : null);
  const cursors = await Promise.all(ENRICHMENT_FEEDS.map((x) => a.store.getCursor(x.key)));
  const needed = a.importedAny || f.refresh || cursors.some((c) => !c) || ENRICHMENT_FEEDS.some((x) => { const age = ageMs(x.key); return age === null || age > maxMs; });
  const failed = new Map<string, string>();
  if (needed && !f.offline) {
    // Enrichments attach only to advisories already stored, and the feeds skip unchanged catalogs: re-apply from scratch.
    for (const x of ENRICHMENT_FEEDS) await a.store.setCursor(x.key, null);
    a.log('Loading CISA KEV and FIRST EPSS ...');
    for (const x of ENRICHMENT_FEEDS) {
      const feed = x.key === 'kev' ? new KevFeed({ http: a.http, logger: a.logger }) : new EpssFeed({ http: a.http, logger: a.logger });
      const out = await tryBackfillEnrichments(feed, a.store, a.logger);
      if (out.error) failed.set(x.key, out.error.errorClass);
      else enrichedAt[x.key] = now.toISOString();
    }
    // Digests only when everything was enriched: otherwise the next run must not skip re-applying.
    await saveImportState(a.dbDir, { enrichedAt, ...(failed.size ? {} : { osvDigests: a.importDigests }) });
  }
  const gaps: CoverageGap[] = [];
  const data: AdvisoryDataAge[] = [];
  for (const x of ENRICHMENT_FEEDS) {
    const age = ageMs(x.key);
    const ageHours = age === null ? null : Math.round(age / 360_000) / 10;
    const stale = age === null || age > maxMs;
    data.push({ source: x.key, fetchedAt: enrichedAt[x.key] ?? null, ageHours, stale });
    const err = failed.get(x.key);
    let detail: string | undefined;
    if (err) detail = `${x.label} could not be loaded (${err}): ${x.what} ${age === null ? 'are missing' : `come from data ${hours(ageHours)} old`}`;
    else if (f.offline && age === null) detail = `${x.label} was never loaded (offline): ${x.what} are missing`;
    else if (f.offline && stale) detail = `${x.label} data is ${hours(ageHours)} old (offline, not refreshed): ${x.what} may be out of date`;
    if (f.offline && !detail && age !== null) a.log(`  offline: ${x.label} data is ${hours(ageHours)} old`);
    if (detail) gaps.push({ kind: 'advisory-source-unavailable', count: 1, detail });
  }
  return { gaps, data };
}

export function sortAdvisoryData(d: readonly AdvisoryDataAge[]): AdvisoryDataAge[] {
  return [...d].sort((x, y) => (x.source < y.source ? -1 : x.source > y.source ? 1 : 0));
}

/** --offline: every request fails at once (fix lookups and resolvers report it; nothing leaves the machine). */
export class OfflineHttpClient implements HttpClient {
  async request(req: Parameters<HttpClient['request']>[0]): Promise<never> {
    let host = '?';
    try { host = new URL(req.url).host; } catch { /* keep "?" */ }
    throw Object.assign(new Error(`offline: ${req.method} ${host} not fetched`), { name: 'OfflineError' });
  }
}

/** FetchHttpClient retry notices for the user (origin + path only). */
export function logRetry(log: (m: string) => void) {
  return (e: { url: string; attempt: number; delayMs: number; reason: string }) => log(`  ${e.reason} from ${e.url}; retry ${e.attempt} in ${(e.delayMs / 1000).toFixed(1)} s`);
}

/**
 * Documented CLI exit codes. 0: report written. 1: unexpected error. 2: usage error. 3: a required external
 * tool is not installed (syft for `scan --image`, cdxgen for `--inventory cdxgen`); the message says how to install it.
 */
export const EXIT_TOOL_MISSING = 3;
export function cliExitCode(err: unknown): number {
  return err instanceof CdxgenNotInstalledError || (err instanceof Error && err.name === 'SyftNotInstalledError') ? EXIT_TOOL_MISSING : 1;
}

function sortedRecord(r: Record<string, number>): Record<string, number> {
  return Object.fromEntries(Object.entries(r).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
}

/** The finding's view of an asset: identity plus where to fix it (each location field only when known). */
export function scanAsset(asset: Asset): ScanFinding['asset'] {
  const l = asset.location;
  return {
    name: asset.name, version: asset.version,
    ...(asset.ecosystem ? { ecosystem: asset.ecosystem } : {}),
    ...(asset.purl ? { purl: asset.purl } : {}),
    ...(l.manifestPath ? { manifestPath: l.manifestPath } : {}),
    direct: l.direct,
    ...(typeof l.line === 'number' && l.line > 0 ? { line: l.line } : {}),
    ...(l.declaredIn?.path ? { declaredIn: { path: l.declaredIn.path, ...(typeof l.declaredIn.line === 'number' && l.declaredIn.line > 0 ? { line: l.declaredIn.line } : {}) } } : {}),
    ...(l.introducedBy?.length ? { introducedBy: l.introducedBy.map((c) => [...c]) } : {}),
    ...(l.scope ? { scope: l.scope } : {}),
  };
}

export function toFinding(adv: Advisory, asset: Asset, owner: OwnerMatch, priority: Priority, fix: FixCandidate | null, uncertain?: string, fixChecked = false): ScanFinding {
  const scores = adv.cvss.map((c) => c.score).filter((x): x is number => typeof x === 'number');
  return {
    advisoryId: adv.id,
    aliases: adv.aliases,
    summary: adv.summary,
    malicious: adv.malicious === true,
    kev: !!adv.kev,
    ...(adv.epss ? { epss: adv.epss.score } : {}),
    ...(scores.length ? { cvss: Math.max(...scores) } : {}),
    priority,
    asset: scanAsset(asset),
    owner,
    fix,
    // Only after a fix lookup (see fixReleaseStatus): a found fix means released; none found, the advisory says why.
    ...(fixChecked ? (() => { const s = fix ? 'released' as const : fixReleaseStatus(adv, asset); return s ? { fixStatus: s } : {}; })() : {}),
    ...(uncertain ? { uncertain } : {}),
  };
}
