import { readdir, readFile } from 'node:fs/promises';
import { dirname, join, relative, sep } from 'node:path';
import { assetId, type Asset, type Sbom } from '@cvecatcher/contracts';
import { DEFAULT_SKIP_DIRS, isDevTreePath, purlFor } from './reconcile.js';

/** Structural port of @cvecatcher/ecosystems createGradleProjectResolver (inventory does not depend on ecosystems). */
export interface GradleResolverPort {
  resolve(files: {
    buildFiles: { relPath: string; content: string }[];
    catalogs: { relPath: string; content: string }[];
    properties?: { relPath: string; content: string }[];
    /** Convention plugin sources (build-logic / buildSrc). Ignored by resolvers that do not read them. */
    conventionPlugins?: { relPath: string; content: string }[];
    /** Settings.gradle(.kts) (their declared repositories). Ignored by resolvers that do not read them. */
    settingsFiles?: { relPath: string; content: string }[];
    /**
     * Dependency-guard baselines. A per-configuration resolver skips the unit a baseline records (it is the exact
     * classpath, inventoried here at its own path). Ignored by resolvers that do not read them.
     */
    baselines?: { relPath: string; content: string }[];
  }): Promise<{
    /** `configurations` = the classpaths a per-configuration resolver found this version in. */
    /** `introducedBy` = chains from a direct dependency (AssetLocation.introducedBy). */
    packages: { name: string; version: string; direct: boolean; scope: 'runtime' | 'development'; manifestPath: string; configurations?: string[]; introducedBy?: string[][] }[];
    gaps: string[];
  }>;
}

export interface GradleBuild {
  root: string; buildFiles: string[]; catalogs: string[]; properties: string[]; conventionPlugins: string[];
  /** Settings.gradle(.kts) files of the build (root and included builds). */
  settingsFiles: string[];
  /**
   * Committed dependency-guard baselines (`<module>/dependencies/<configuration>.txt`, one `g:a:v` per line):
   * the exact resolved classpath of that configuration, at no cost (dogfood nowinandroid: the only source of the
   * shipped guava 31.1-android).
   */
  baselines: string[];
  /** A project gradle.lockfile exists: the build's dependencies are locked (buildscript/settings locks do not count). */
  locked: boolean;
  /** Every gradle.lockfile, buildscript-gradle.lockfile and settings-gradle.lockfile of the build. */
  lockfiles: string[];
}

const BUILD_FILE = /(^|\/)build\.gradle(\.kts)?$/;
const SETTINGS_FILE = /(^|\/)settings\.gradle(\.kts)?$/;
const CATALOG = /(^|\/)gradle\/[^/]+\.versions\.toml$/;
/** Project dependency locks. */
const LOCKFILE = /(^|\/)gradle\.lockfile$/;
/** Every Gradle lockfile, including the build's own classpath locks (plugins, settings plugins). */
const ANY_LOCKFILE = /(^|\/)(buildscript-|settings-)?gradle\.lockfile$/;
const BUILD_LOCKFILE = /(^|\/)(buildscript-|settings-)gradle\.lockfile$/;
const PROPERTIES = /(^|\/)gradle\.properties$/;
/** dependency-guard baselines: <module>/dependencies/<configuration>Classpath.txt next to the module's build script. */
const BASELINE = /(^|\/)dependencies\/[A-Za-z][\w]*Classpath\.txt$/;
/** Convention plugin sources of an included build-logic build or buildSrc. */
const CONVENTION = /(^|\/)(buildSrc|build-logic)\/(.+\/)?src\/main\/(kotlin|groovy)\/.+\.(kt|groovy)$/;

/** Gradle builds in a checkout: one per settings.gradle(.kts) (or a lone top-level build script), files assigned to the deepest enclosing build. */
export async function findGradleBuilds(root: string, excluded: (rel: string) => boolean = () => false): Promise<GradleBuild[]> {
  const files: string[] = [];
  const walk = async (dir: string): Promise<void> => {
    let entries;
    try { entries = await readdir(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const full = join(dir, e.name);
      const rel = relative(root, full).split(sep).join('/');
      if (excluded(rel)) continue;
      if (e.isDirectory()) { if (!DEFAULT_SKIP_DIRS.has(e.name) && !e.name.startsWith('.')) await walk(full); }
      else if (BUILD_FILE.test(rel) || SETTINGS_FILE.test(rel) || CATALOG.test(rel) || ANY_LOCKFILE.test(rel) || PROPERTIES.test(rel) || CONVENTION.test(rel) || BASELINE.test(rel)) files.push(rel);
    }
  };
  await walk(root);
  const dirOf = (rel: string) => (dirname(rel) === '.' ? '' : dirname(rel));
  const roots = new Set(files.filter((f) => SETTINGS_FILE.test(f)).map(dirOf));
  if (!roots.size && files.some((f) => BUILD_FILE.test(f) && dirOf(f) === '')) roots.add('');
  // Included builds (build-logic with its own settings) belong to the enclosing build as tooling, not a separate build.
  const sorted = [...roots].sort((a, b) => a.length - b.length);
  const top = sorted.filter((r) => !sorted.some((o) => o !== r && (o === '' || r.startsWith(`${o}/`))));
  const owner = (f: string) => top.filter((r) => r === '' || f === r || f.startsWith(`${r}/`)).sort((a, b) => b.length - a.length)[0];
  return top.map((r) => {
    const mine = files.filter((f) => owner(f) === r);
    return {
      root: r,
      buildFiles: mine.filter((f) => BUILD_FILE.test(f)),
      catalogs: mine.filter((f) => CATALOG.test(f)),
      properties: mine.filter((f) => PROPERTIES.test(f)).sort((a, b) => a.length - b.length),
      conventionPlugins: mine.filter((f) => CONVENTION.test(f)),
      settingsFiles: mine.filter((f) => SETTINGS_FILE.test(f)),
      baselines: mine.filter((f) => BASELINE.test(f) && !CONVENTION.test(f) && files.some((b) => BUILD_FILE.test(b) && dirOf(b) === dirOf(dirOf(f)))),
      locked: mine.some((f) => LOCKFILE.test(f)),
      lockfiles: mine.filter((f) => ANY_LOCKFILE.test(f)),
    };
  });
}


// ---------------------------------------------------------------- lockfiles
/**
 * Lockfile parsing and configuration scopes. Keep in sync with @cvecatcher/ecosystems maven/adapter.ts
 * (parseGradleLockfile, gradleConfigurationScope, gradleLockScope): inventory does not depend on ecosystems.
 */
export interface GradleLockLine { name: string; version: string; configurations: string[] }
type LockScope = 'runtime' | 'build' | 'development';
const LOCK_SCOPE_RANK: Record<LockScope, number> = { runtime: 3, build: 2, development: 1 };
const DEV_LOCK_CONFIG = /^(test|androidTest|testFixtures|jmh|latest[A-Z0-9]|benchmark|debug|baselineProfile)|(Test|Tests|TestFixtures|Jmh|Benchmark|Debug)(?=[A-Z0-9_]|$)/;
const BUILD_LOCK_CONFIG = new RegExp([
  '(^c|C)ompileClasspath$', '(^a|A)nnotationProcessor$', '(^c|C)ompileProtoPath$', 'DependenciesMetadata$', '^(kapt|ksp)',
  '^(classpath|spotbugs|codenarc|checkstyle|pmd|detekt|ktlint|jacoco|zinc|scalaCompilerPlugins|muzzle|errorprone|lint|buildTimeInstrumentationPlugin)',
  'Compiler(Plugin)?Classpath$',
].join('|'));

/** test*, androidTest*, latestDep*, jmh* -> development; *CompileClasspath, annotationProcessor, tooling -> build; else runtime. */
export function gradleConfigurationScope(configuration: string): LockScope {
  if (DEV_LOCK_CONFIG.test(configuration)) return 'development';
  if (BUILD_LOCK_CONFIG.test(configuration)) return 'build';
  return 'runtime';
}

/** Strongest scope over a line's configurations; every line of a buildscript-/settings- lockfile is 'build'. */
export function gradleLockScope(configurations: readonly string[], lockfilePath = 'gradle.lockfile'): LockScope {
  if (BUILD_LOCKFILE.test(lockfilePath)) return 'build';
  let best: LockScope | undefined;
  for (const c of configurations) {
    const s = gradleConfigurationScope(c);
    if (best === undefined || LOCK_SCOPE_RANK[s] > LOCK_SCOPE_RANK[best]) best = s;
  }
  return best ?? 'runtime';
}

/** Every distinct (artifact, version) of a Gradle lockfile with its configurations; sorted. */
export function parseGradleLockLines(content: string): GradleLockLine[] {
  const out = new Map<string, GradleLockLine>();
  for (const raw of content.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith('empty=')) continue;
    const eq = line.indexOf('=');
    const coord = eq < 0 ? line : line.slice(0, eq);
    const confs = eq < 0 ? [] : line.slice(eq + 1).split(',').map((c) => c.trim()).filter(Boolean);
    const [g, a, v] = coord.trim().split(':');
    if (!g || !a || !v) continue;
    const key = `${g}:${a}:${v}`;
    const prev = out.get(key);
    if (prev) prev.configurations.push(...confs);
    else out.set(key, { name: `${g}:${a}`, version: v, configurations: confs });
  }
  return [...out.values()]
    .map((e) => ({ ...e, configurations: [...new Set(e.configurations)].sort(cmp) }))
    .sort((x, y) => cmp(x.name, y.name) || cmp(x.version, y.version));
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/**
 * Gradle lockfiles are what Gradle resolved, so they are authoritative for the Maven assets attributed to them.
 * Reconcile treats a manifest as one version per artifact (it "corrects" a second version onto the first asset), so
 * this runs after it and replaces those assets with one per lock line: every (artifact, version), with the usage scope
 * of its configurations and the configurations themselves (contracts v0.4). Direct flags already set are kept.
 */
function applyLockfiles(assets: Asset[], sbom: Sbom, lockfiles: { relPath: string; content: string }[]): { assets: Asset[]; components: number } {
  if (!lockfiles.length) return { assets, components: 0 };
  const paths = new Set(lockfiles.map((l) => l.relPath));
  const direct = new Set<string>();
  const kept: Asset[] = [];
  for (const a of assets) {
    const p = a.location.manifestPath;
    if (a.ecosystem === 'maven' && p !== undefined && paths.has(p)) {
      if (a.location.direct) direct.add(`${p}|${a.name}@${a.version}`);
    } else kept.push(a);
  }
  let components = 0;
  for (const l of lockfiles) {
    for (const e of parseGradleLockLines(l.content)) {
      const purl = purlFor('maven', e.name, e.version);
      if (!purl) continue;
      const scope = isDevTreePath(l.relPath) ? 'development' : gradleLockScope(e.configurations, l.relPath);
      kept.push({
        id: assetId(sbom.tenantId, sbom.targetId, l.relPath, purl), tenantId: sbom.tenantId, kind: 'package', purl, ecosystem: 'maven',
        name: e.name, version: e.version,
        location: {
          targetId: sbom.targetId, manifestPath: l.relPath, direct: direct.has(`${l.relPath}|${e.name}@${e.version}`), scope,
          ...(e.configurations.length ? { configuration: e.configurations.join(',') } : {}),
        },
      });
      components++;
    }
  }
  return { assets: kept, components };
}

/**
 * Dependency-guard baseline lines (`group:artifact:version`, sorted, deduplicated). Other lines (project
 * modules, comments, `g:a` without a version) are skipped.
 */
export function parseDependencyGuardBaseline(content: string): { name: string; version: string }[] {
  const out = new Map<string, { name: string; version: string }>();
  for (const raw of content.split(/\r?\n/)) {
    const m = /^([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([A-Za-z0-9_.+-]+)$/.exec(raw.trim());
    if (m) out.set(`${m[1]}:${m[2]}:${m[3]}`, { name: `${m[1]}:${m[2]}`, version: m[3]! });
  }
  return [...out.values()].sort((x, y) => cmp(x.name, y.name) || cmp(x.version, y.version));
}

/** Configuration a baseline file records (`app/dependencies/prodReleaseRuntimeClasspath.txt` -> prodReleaseRuntimeClasspath). */
export function baselineConfiguration(relPath: string): string {
  return relPath.slice(relPath.lastIndexOf('/') + 1).replace(/\.txt$/, '');
}

/**
 * Gradle lockfiles (all three kinds) become the authoritative inventory of their path (see applyLockfiles). Then,
 * for every Gradle build without gradle.lockfile: resolve statically (when a resolver is configured) and merge the
 * packages into the SBOM, or record a coverage gap. Builds with lockfiles are left to reconcile (authoritative).
 */
export async function applyGradleResolution(
  sbom: Sbom,
  o: { root: string; resolver?: GradleResolverPort; excluded?: (rel: string) => boolean },
): Promise<{ sbom: Sbom; added: number; gaps: string[]; lockfileComponents: number }> {
  const gaps: string[] = [];
  const builds = await findGradleBuilds(o.root, o.excluded);
  const lockfiles: { relPath: string; content: string }[] = [];
  for (const rel of builds.flatMap((b) => b.lockfiles).sort(cmp)) {
    try {
      lockfiles.push({ relPath: rel, content: await readFile(join(o.root, rel), 'utf8') });
    } catch {
      gaps.push(`Gradle lockfile ${rel} could not be read`);
    }
  }
  const locked = applyLockfiles(sbom.components.map((a) => ({ ...a, location: { ...a.location } })), sbom, lockfiles);
  const assets = locked.assets;
  const byId = new Map(assets.map((a) => [a.id, a]));
  let added = 0;
  // dependency-guard baselines: exact versions of one configuration, attributed to the baseline file. WP-79: they are
  // also passed to the resolver, which then does not resolve that module's classpath statically (the baseline overrides
  // it); other modules' classpaths are still resolved, so the same artifact can be listed at another version elsewhere.
  const baselineText = new Map<string, string>();
  for (const rel of builds.flatMap((b) => b.baselines).sort(cmp)) {
    let content: string;
    try { content = await readFile(join(o.root, rel), 'utf8'); } catch { gaps.push(`Gradle baseline ${rel} could not be read`); continue; }
    baselineText.set(rel, content);
    const configuration = baselineConfiguration(rel);
    const scope = isDevTreePath(rel) ? 'development' : gradleConfigurationScope(configuration);
    for (const e of parseDependencyGuardBaseline(content)) {
      const purl = purlFor('maven', e.name, e.version);
      if (!purl) continue;
      const id = assetId(sbom.tenantId, sbom.targetId, rel, purl);
      if (byId.has(id)) continue;
      const asset: Asset = {
        id, tenantId: sbom.tenantId, kind: 'package', purl, ecosystem: 'maven', name: e.name, version: e.version,
        location: { targetId: sbom.targetId, manifestPath: rel, direct: false, scope, configuration },
      };
      assets.push(asset);
      byId.set(id, asset);
      added++;
    }
  }
  for (const b of builds) {
    const where = b.root || '(repository root)';
    if (b.locked || !b.buildFiles.length) continue;
    if (!o.resolver) {
      gaps.push(`Gradle build ${where}: no gradle.lockfile and transitive resolution is off; only versions written in the catalog/build scripts are known`);
      continue;
    }
    const read = async (rel: string) => ({ relPath: rel, content: await readFile(join(o.root, rel), 'utf8') });
    let res;
    try {
      res = await o.resolver.resolve({
        buildFiles: await Promise.all(b.buildFiles.map(read)),
        catalogs: await Promise.all(b.catalogs.map(read)),
        properties: await Promise.all(b.properties.map(read)),
        ...(b.conventionPlugins.length ? { conventionPlugins: await Promise.all(b.conventionPlugins.map(read)) } : {}),
        ...(b.settingsFiles.length ? { settingsFiles: await Promise.all(b.settingsFiles.map(read)) } : {}),
        ...(b.baselines.some((r) => baselineText.has(r)) ? { baselines: b.baselines.filter((r) => baselineText.has(r)).map((r) => ({ relPath: r, content: baselineText.get(r)! })) } : {}),
      });
    } catch (e) {
      gaps.push(`Gradle build ${where}: static resolution failed (${e instanceof Error ? e.message : 'error'})`);
      continue;
    }
    gaps.push(...res.gaps.map((g) => `Gradle build ${where}: ${g}`));
    for (const p of res.packages) {
      const purl = purlFor('maven', p.name, p.version);
      if (!purl) continue;
      const id = assetId(sbom.tenantId, sbom.targetId, p.manifestPath, purl);
      const prev = byId.get(id);
      if (prev) {
        prev.location.direct ||= p.direct;
        if (p.scope === 'runtime' || !prev.location.scope) prev.location.scope = p.scope;
        if (p.configurations?.length && !prev.location.configuration) prev.location.configuration = p.configurations.join(',');
        if (!prev.location.direct && p.introducedBy?.length && !prev.location.introducedBy) prev.location.introducedBy = p.introducedBy.slice(0, 5);
        continue;
      }
      const asset: Asset = {
        id, tenantId: sbom.tenantId, kind: 'package', purl, ecosystem: 'maven', name: p.name, version: p.version,
        location: {
          targetId: sbom.targetId, manifestPath: p.manifestPath, direct: p.direct, scope: p.scope,
          ...(p.configurations?.length ? { configuration: p.configurations.join(',') } : {}),
          ...(!p.direct && p.introducedBy?.length ? { introducedBy: p.introducedBy.slice(0, 5) } : {}),
        },
      };
      assets.push(asset);
      byId.set(id, asset);
      added++;
    }
  }
  // Dedupe by id (a lock line can equal an asset another path attributed identically), deterministic order.
  const unique = [...new Map(assets.map((a) => [a.id, a])).values()];
  const components = unique.sort((x, y) => cmp(x.purl ?? '', y.purl ?? '') || cmp(x.location.manifestPath ?? '', y.location.manifestPath ?? '') || cmp(x.id, y.id));
  const coverageGaps = [...new Set([...(sbom.coverageGaps ?? []), ...gaps])].sort();
  return { sbom: { ...sbom, components, ...(coverageGaps.length ? { coverageGaps } : {}) }, added, gaps, lockfileComponents: locked.components };
}
