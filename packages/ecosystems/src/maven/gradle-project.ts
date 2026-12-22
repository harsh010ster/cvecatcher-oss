import type { HttpClient } from '@cvecatcher/contracts';
import { gradleCatalogIndex, MAVEN_CENTRAL } from './adapter.js';
import { configurationScope, gradleCatalogBundles, gradleVariables, parseConventionPlugin, parseGradleBuildDetailed, type GradleDependency, type GradleProjectDependency } from './gradle-build.js';
import { createMavenProjectResolver, type MavenPomFile, type MavenProjectResolverDeps, type MavenResolvedPackage } from './pom-project.js';
import { createMavenGraphResolver, shortestChains, type MavenGraphResult } from './resolve.js';
import { declaredRepositoriesHttp } from './repositories.js';
import { publicRepositoryUrl } from './sbt.js';

export interface GradleProjectFiles {
  /** Repo-relative build scripts (build.gradle / build.gradle.kts) of one Gradle build, incl. subprojects. */
  buildFiles: { relPath: string; content: string }[];
  /** Repo-relative version catalogs (gradle/libs.versions.toml). Only the `libs` catalog is read by accessors. */
  catalogs: { relPath: string; content: string }[];
  /** gradle.properties files of the build (root first). */
  properties?: { relPath: string; content: string }[];
  /**
   * Convention plugin sources (build-logic / buildSrc src/main/kotlin|groovy). The dependencies they add apply to
   * every module using the plugin; they are read through the catalog API (libs.findLibrary("x")).
   */
  conventionPlugins?: { relPath: string; content: string }[];
  /**
   * Settings.gradle(.kts) of the build. Only their `repositories { }` are read (dependencyResolutionManagement /
   * pluginManagement), so artifacts on declared public repositories such as Google Maven are resolved too.
   */
  settingsFiles?: { relPath: string; content: string }[];
  /**
   * Committed dependency-guard baselines (`<module>/dependencies/<configuration>.txt`). A baseline of a module's
   * runtime/compile classpath replaces the static resolution of that unit (the caller inventories the baseline itself).
   */
  baselines?: { relPath: string; content: string }[];
}

export interface GradleResolvedPackage {
  name: string;
  version: string;
  direct: boolean;
  scope: 'runtime' | 'development';
  /** File whose edit changes this package: the catalog or build script declaring it (or its direct parent). */
  manifestPath: string;
  via: string[];
  /** The classpaths (resolution units) this version was resolved in, e.g. runtimeClasspath, testRuntimeClasspath. */
  configurations?: string[];
  /** Chains from a direct dependency (deps.dev graph paths), shortest first, at most 5. */
  introducedBy?: string[][];
}

export interface GradleProjectResolver {
  resolve(files: GradleProjectFiles): Promise<{ packages: GradleResolvedPackage[]; gaps: string[] }>;
  /**
   * The same static resolver also serves Maven pom.xml projects (parent POM, BOM imports, Maven nearest-wins),
   * so every caller that enables Gradle resolution gets Maven resolution with the same opt-in and HTTP client.
   */
  resolvePoms(files: MavenPomFile[]): Promise<{ packages: MavenResolvedPackage[]; gaps: string[] }>;
}

/** Google's Maven repository (`google()`): AndroidX, Firebase, Play services, AGP. Not on Maven Central or deps.dev. */
export const GOOGLE_MAVEN = 'https://maven.google.com';

/**
 * Public repositories a Gradle build declares besides Maven Central, in declaration order (WP-58, dogfood nowinandroid:
 * the Compose and Firebase BOMs and every AndroidX/Firebase graph live on Google Maven only, so they were 404 gaps).
 * Recognises `google()` / `google { content { ... } }`, `maven("url")`, `maven(url = "url")`, `maven { url = uri("url") }`,
 * `maven { url "url" }` and `maven { setUrl("url") }`. A URL that is not a known public repository is never contacted
 * (coordinates are not sent to unknown hosts); it is counted in `skipped`.
 */
export function gradleRepositories(scripts: string[]): { repositories: string[]; skipped: number } {
  const repositories: string[] = [];
  let skipped = 0;
  const add = (url: string) => { if (url !== MAVEN_CENTRAL && !repositories.includes(url)) repositories.push(url); };
  for (const raw of scripts) {
    const src = raw.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^:"'])\/\/.*$/gm, '$1');
    const re = /\bgoogle\s*(?:\(\s*\)|\{)|\bmaven\s*(?:\(\s*(?:url\s*=\s*)?(?:uri\s*\(\s*)?["']([^"'\n]+)["']|\{[^{}]*?(?:url\s*=?\s*|setUrl\s*\(\s*)(?:uri\s*\(\s*)?["']([^"'\n]+)["'])/g;
    for (const m of src.matchAll(re)) {
      const url = m[1] ?? m[2];
      if (url === undefined) { add(GOOGLE_MAVEN); continue; }
      const pub = publicRepositoryUrl(url);
      if (pub) add(pub === 'https://dl.google.com/dl/android/maven2' ? GOOGLE_MAVEN : pub);
      else skipped++;
    }
  }
  return { repositories, skipped };
}

/**
 * deps.dev answers `:dependencies` with HTTP 200, no edges and an `error` when it could not resolve an artifact's graph
 * (dogfood nowinandroid: roborazzi 1.56.0 and robolectric 4.16, "unexpected symbolic version: Maven:androidx...").
 * Taken as is, that is a complete graph without dependencies, so the whole subtree went missing silently. Answer 404
 * instead: resolveMavenGraph then walks the per-version `:requirements` (WP-58; the same check belongs in resolve.ts).
 */
export function withFailedGraphsAsMissing(http: HttpClient, depsDevBase = 'https://api.deps.dev/v3'): HttpClient {
  const base = depsDevBase.replace(/\/+$/, '');
  return {
    async request(req) {
      const res = await http.request(req);
      if (req.method !== 'GET' || res.status !== 200 || !req.url.startsWith(base) || !req.url.endsWith(':dependencies')) return res;
      let body: { edges?: unknown[]; error?: string };
      try { body = JSON.parse(new TextDecoder().decode(res.body)) as typeof body; } catch { return res; }
      if (!body.error || (body.edges?.length ?? 0) > 0) return res;
      return { status: 404, headers: { 'content-type': 'application/json' }, body: new TextEncoder().encode('{"error":"graph not resolved by deps.dev"}') };
    },
  };
}

/** Build tooling (convention plugins, buildSrc): never ships with the product. */
const BUILD_LOGIC = /(^|\/)(buildSrc|build-logic|gradle\/plugins)\//;

// ---------------------------------------------------------------- per-configuration model

/**
 * The classpath a declaration contributes to (WP-79, WP-58 open question 1). Gradle resolves every configuration of every
 * module on its own; one merged highest-wins graph let a test/tooling requirement raise a shipped version (nowinandroid:
 * guava 33.4.8-jre over the app's 31.1-android) and hid the second version of an artifact (bcprov 1.79 next to 1.81).
 *   runtime  implementation / api / runtimeOnly and their flavor/release variants (prodImplementation, releaseApi, ...)
 *   compile  compileOnly / compileOnlyApi (compile classpath only)
 *   debug    debug / benchmark build types (debugImplementation, demoDebugApi, ...)
 *   test     unit tests, test fixtures, integration/functional tests, jmh, screenshot tests
 *   androidTest  instrumented tests
 *   tooling  everything else that never ships (ksp, kapt, annotationProcessor, lintChecks, detekt, ...): one unit per name
 */
type DeclarationKind = 'runtime' | 'compile' | 'debug' | 'test' | 'androidTest' | 'tooling';

const ANDROID_TEST = /^androidTest|AndroidTest/;
const TEST = /^(test|testFixtures|integrationTest|functionalTest|jmh|screenshotTest)|(Test|UnitTest|TestFixtures|ScreenshotTest)(Implementation|Api|CompileOnly|RuntimeOnly)$/;
const DEBUG = /^(debug|benchmark)|(Debug|Benchmark)(Implementation|Api|CompileOnly|RuntimeOnly)$/;
const COMPILE_ONLY = /^compileOnly(Api)?$|[a-z]CompileOnly(Api)?$/;
const RUNTIME = /^(implementation|api|runtimeOnly)$|[a-z](Implementation|Api|RuntimeOnly)$/;

export function declarationKind(configuration: string): DeclarationKind {
  if (ANDROID_TEST.test(configuration)) return 'androidTest';
  if (TEST.test(configuration)) return 'test';
  if (DEBUG.test(configuration)) return 'debug';
  if (COMPILE_ONLY.test(configuration)) return 'compile';
  if (RUNTIME.test(configuration) && configurationScope(configuration) === 'runtime') return 'runtime';
  return 'tooling';
}

/** In runtimeElements of the declaring project (consumers see it at runtime): not compileOnly / runtime-only test kinds. */
const exportsRuntime = (c: string) => declarationKind(c) === 'runtime';
/** In apiElements (consumers compile against it): api, compileOnlyApi and variant *Api. */
const exportsApi = (c: string) => declarationKind(c) === 'runtime' && /(^a|A)pi$/.test(c) || /(^c|C)ompileOnlyApi$/.test(c);

interface Declared extends GradleDependency { manifestPath: string }

interface GradleModule {
  /** Gradle path (`:core:data`, `:` for the root project). */
  path: string;
  buildFile: string;
  /** Build tooling (build-logic / buildSrc): every classpath is development. */
  tooling: boolean;
  /** Applies an Android plugin (or has an `android { }` block): its classpaths request the Android JVM environment. */
  android: boolean;
  declared: Declared[];
  projects: { configuration: string; target: string }[];
}

const CLASSPATH_UNITS = new Set(['runtimeClasspath', 'compileClasspath', 'debugRuntimeClasspath', 'testRuntimeClasspath', 'androidTestRuntimeClasspath', 'coreLibraryDesugaring']);
/** Tooling units (ksp, kapt, lintChecks, ...) resolve for the build's own JVM, not for the Android target. */
const TOOLING_UNIT = (configuration: string) => !CLASSPATH_UNITS.has(configuration);

/** One classpath to resolve: Gradle resolves each on its own (highest version wins inside it, never across them). */
interface ResolutionUnit { module: GradleModule; configuration: string; runtime: boolean; declared: Declared[] }

/**
 * `android { }`, an Android Gradle plugin id (`com.android.application|library|test|dynamic-feature`) or a catalog alias
 * of a convention plugin for one (`libs.plugins.nowinandroid.android.library`); not `...android.lint`, which JVM modules
 * apply too.
 */
const ANDROID_MODULE = /^\s*android\s*\{|["']com\.android\.(application|library|test|dynamic-feature)["']|\bplugins(?:\.\w+)*\.android\.(application|library|test|feature|dynamic)\b/m;

/**
 * Gradle variant-aware selection: Guava publishes Gradle Module Metadata since 32.1.0 whose `android` variants
 * carry the `-android` jar under the `-jre` version. An Android module requesting `33.4.8-jre` (robolectric 4.16) gets
 * guava-33.4.8-android.jar, so the code on its classpath is the `-android` flavor. Tooling classpaths (ksp, lint) run on
 * the standard JVM and keep `-jre`.
 */
export function androidFlavor(name: string, version: string): string {
  if (name !== 'com.google.guava:guava') return version;
  const m = /^(\d+)\.(\d+)(\.\d+)?-jre$/.exec(version);
  if (!m) return version;
  const [maj, min] = [Number(m[1]), Number(m[2])];
  return maj > 32 || (maj === 32 && min >= 1) ? version.replace(/-jre$/, '-android') : version;
}

/** The `plugins { }` block and a top-level `android {` line of a build script (not gradlePlugin registrations). */
function pluginsAndAndroidBlocks(src: string): string {
  const out: string[] = [];
  const re = /^\s*plugins\s*\{([^}]*)\}/gm;
  for (const m of src.matchAll(re)) out.push(m[1]!);
  if (/^android\s*\{/m.test(src)) out.push('android {');
  return out.join('\n');
}

const camel = (seg: string) => seg.replace(/[-_]+([A-Za-z0-9])/g, (_, c: string) => c.toUpperCase());

/** Configuration a dependency-guard baseline records, mapped to the unit it replaces (`prodReleaseRuntimeClasspath` -> runtimeClasspath). */
export function baselineUnit(configuration: string): string | undefined {
  if (/AndroidTest|UnitTest|^test|Test[A-Z]|Debug|^debug|Benchmark|^benchmark/.test(configuration)) return undefined;
  if (/(^r|R)untimeClasspath$/.test(configuration)) return 'runtimeClasspath';
  if (/(^c|C)ompileClasspath$/.test(configuration)) return 'compileClasspath';
  return undefined;
}

/**
 * Static Gradle resolution for one build (per module and configuration). Every build script is a module; its
 * declarations and its project dependencies (`projects.x`, `project(":x")`) define the module's classpaths:
 *   runtimeClasspath           runtime declarations + runtimeElements of the projects it uses at runtime   (ships)
 *   compileClasspath           runtime (minus runtimeOnly) + compileOnly declarations + apiElements of used projects
 *   debugRuntimeClasspath      runtime + debug declarations (only when the module has debug declarations)
 *   testRuntimeClasspath       runtime + debug + test declarations
 *   androidTestRuntimeClasspath runtime + debug + androidTest declarations
 *   <tooling configuration>    the declarations of that configuration alone (ksp, kapt, lintChecks, ...)
 * Each unit is resolved on its own with resolveMavenGraph semantics (lookups shared across units); scope comes from the
 * unit: only runtimeClasspath (and coreLibraryDesugaring) of a product module is `runtime`. A package is reported once
 * per (name, version), attributed as before to the catalog or build script declaring it (or its direct parent), with the
 * units it was resolved in as `configurations`. A committed dependency-guard baseline replaces the static resolution of
 * its module's unit (it is the exact classpath and is inventoried at its own path by the caller).
 * Convention plugin dependencies apply to every product module (which modules apply which plugin is not modelled).
 */
export function createGradleProjectResolver(deps: MavenProjectResolverDeps): GradleProjectResolver {
  const maven = createMavenProjectResolver(deps);
  return {
    resolvePoms: (files) => maven.resolvePoms(files),
    async resolve(files) {
      const catalog = files.catalogs.find((c) => /(^|\/)libs\.versions\.toml$/.test(c.relPath));
      const index = catalog ? gradleCatalogIndex(catalog.relPath, catalog.content) : new Map();
      const bundles = catalog ? gradleCatalogBundles(catalog.content) : new Map<string, string[]>();
      const unparsed: string[] = [];
      const structural: string[] = [];
      const note = (relPath: string, configs: string[]) => {
        if (!configs.length) return;
        const names = [...new Set(configs)].sort();
        unparsed.push(`${relPath}: ${configs.length} dependency declaration(s) not understood statically (configurations: ${names.slice(0, 5).join(', ')}${names.length > 5 ? ', ...' : ''})`);
      };
      const sortedBuildFiles = [...files.buildFiles].sort((a, b) => (a.relPath < b.relPath ? -1 : 1));
      // The build root: the directory of the shallowest settings file, else of the shallowest build script.
      const dirOf = (rel: string) => (rel.includes('/') ? rel.slice(0, rel.lastIndexOf('/')) : '');
      const rootDir = [...(files.settingsFiles ?? []).filter((f) => !BUILD_LOGIC.test(f.relPath)), ...sortedBuildFiles]
        .map((f) => dirOf(f.relPath)).sort((a, b) => a.length - b.length)[0] ?? '';
      const modulePath = (rel: string) => {
        const d = dirOf(rel);
        const inner = rootDir && d.startsWith(`${rootDir}/`) ? d.slice(rootDir.length + 1) : d === rootDir ? '' : d;
        return `:${inner.split('/').filter(Boolean).join(':')}`;
      };

      const modules: GradleModule[] = [];
      const declared: Declared[] = [];
      const rawProjects = new Map<GradleModule, GradleProjectDependency[]>();
      for (const f of sortedBuildFiles) {
        const vars = gradleVariables(f.content, (files.properties ?? []).map((p) => p.content));
        const parsed = parseGradleBuildDetailed(f.content, index, vars, bundles);
        note(f.relPath, parsed.unrecognized);
        const tooling = BUILD_LOGIC.test(f.relPath);
        const mod: GradleModule = { path: modulePath(f.relPath), buildFile: f.relPath, tooling, android: !tooling && ANDROID_MODULE.test(pluginsAndAndroidBlocks(f.content)), declared: [], projects: [] };
        for (const d of parsed.dependencies) {
          const decl: Declared = {
            ...d,
            ...(tooling ? { scope: 'development' as const } : {}),
            manifestPath: d.source === 'catalog' && catalog ? catalog.relPath : f.relPath,
          };
          mod.declared.push(decl);
          declared.push(decl);
        }
        rawProjects.set(mod, parsed.projects);
        modules.push(mod);
      }
      // Convention plugins add dependencies to product modules: scope comes from the configuration, not the path.
      const convention: Declared[] = [];
      for (const f of [...(files.conventionPlugins ?? [])].sort((a, b) => (a.relPath < b.relPath ? -1 : 1))) {
        const parsed = parseConventionPlugin(f.content, index, bundles);
        note(f.relPath, parsed.unrecognized);
        for (const d of parsed.dependencies) convention.push({ ...d, manifestPath: catalog?.relPath ?? f.relPath });
      }
      declared.push(...convention);
      for (const m of modules) if (!m.tooling) m.declared.push(...convention);

      // Project dependencies: type-safe accessors are the camelCased path segments (core.screenshotTesting).
      const byPath = new Map(modules.filter((m) => !m.tooling).map((m) => [m.path, m]));
      const byAccessor = new Map([...byPath.values()].map((m) => [m.path.split(':').filter(Boolean).map(camel).join('.'), m]));
      for (const [m, refs] of rawProjects) {
        for (const r of refs) {
          if (r.variant === 'platform') continue;
          const target = 'accessor' in r.ref ? byAccessor.get(r.ref.accessor) : byPath.get(r.ref.path.startsWith(':') ? r.ref.path : `:${r.ref.path}`);
          if (!target) { structural.push(`${m.buildFile}: project dependency ${'accessor' in r.ref ? `projects.${r.ref.accessor}` : r.ref.path} is not a project of this build`); continue; }
          // testFixtures(project(":x")) is x's test fixtures: their dependencies are test-only, not modelled.
          if (r.variant === 'testFixtures') continue;
          m.projects.push({ configuration: r.configuration, target: target.path });
        }
      }

      // Elements a project exposes to its consumers, transitively through its own project dependencies.
      const elements = (m: GradleModule, api: boolean, seen = new Set<string>()): Declared[] => {
        if (seen.has(m.path)) return [];
        seen.add(m.path);
        const keep = api ? exportsApi : exportsRuntime;
        const out = m.declared.filter((d) => keep(d.configuration));
        for (const p of m.projects) if (keep(p.configuration)) out.push(...elements(byPath.get(p.target)!, api, seen));
        return out;
      };
      const projectDeps = (m: GradleModule, kinds: DeclarationKind[], api: boolean, filter: (c: string) => boolean = () => true): Declared[] =>
        m.projects.filter((p) => kinds.includes(declarationKind(p.configuration)) && filter(p.configuration))
          .flatMap((p) => elements(byPath.get(p.target)!, api, new Set([m.path])));

      const baselineUnits = new Set<string>();
      /** Module path -> exact runtime classpath versions from its baseline (for AGP classpath alignment below). */
      const baselineRuntime = new Map<string, Map<string, string>>();
      for (const b of [...(files.baselines ?? [])].sort((x, y) => (x.relPath < y.relPath ? -1 : 1))) {
        const conf = b.relPath.slice(b.relPath.lastIndexOf('/') + 1).replace(/\.txt$/, '');
        const unit = baselineUnit(conf);
        const owner = modules.find((m) => dirOf(m.buildFile) === dirOf(dirOf(b.relPath)));
        if (!unit || !owner) continue;
        baselineUnits.add(`${owner.path}|${unit}`);
        if (unit === 'runtimeClasspath' && !baselineRuntime.has(owner.path)) {
          const lines = new Map<string, string>();
          for (const raw of b.content.split(/\r?\n/)) {
            const m = /^([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([A-Za-z0-9_.+-]+)$/.exec(raw.trim());
            if (m) lines.set(`${m[1]}:${m[2]}`, m[3]!);
          }
          baselineRuntime.set(owner.path, lines);
        }
      }

      // Modules that ship: not consumed by another project (an app, a published library), or consumed through a runtime
      // configuration of a module that ships. A module only test/debug/tooling configurations use (core:testing,
      // core:screenshot-testing, benchmarks, lint) never ships: its own runtimeClasspath is development.
      const consumers = new Map<string, { from: GradleModule; kind: DeclarationKind }[]>();
      for (const m of modules) for (const p of m.projects) consumers.set(p.target, [...(consumers.get(p.target) ?? []), { from: m, kind: declarationKind(p.configuration) }]);
      const ships = new Set<string>(modules.filter((m) => !m.tooling && !consumers.has(m.path)).map((m) => m.path));
      for (let changed = true; changed;) {
        changed = false;
        for (const m of modules) {
          if (m.tooling || ships.has(m.path)) continue;
          if ((consumers.get(m.path) ?? []).some((c) => c.kind === 'runtime' && ships.has(c.from.path))) { ships.add(m.path); changed = true; }
        }
      }
      // Platforms of the whole build, for classpaths with a versionless declaration and no platform of their own: the
      // BOM is then usually applied by a convention plugin the static reader does not see (nowinandroid: the Compose BOM
      // is added by AndroidCompose.kt, only core:notifications declares it itself). This is the WP-58 merged behavior.
      const buildPlatforms = [...new Map(modules.filter((m) => !m.tooling).flatMap((m) => m.declared).filter((d) => d.kind === 'platform').map((d) => [`${d.name}@${d.version ?? ''}`, d])).values()];

      const units: ResolutionUnit[] = [];
      for (const m of modules) {
        const of = (...kinds: DeclarationKind[]) => m.declared.filter((d) => kinds.includes(declarationKind(d.configuration)));
        const runtime = [...of('runtime'), ...projectDeps(m, ['runtime'], false)];
        const add = (configuration: string, list: Declared[], shipped = false) => {
          if (!list.length || baselineUnits.has(`${m.path}|${configuration}`)) return;
          const own = new Set(list.filter((d) => d.kind === 'platform').map((d) => d.name));
          const fill = list.some((d) => d.kind === 'dependency' && !d.version) ? buildPlatforms.filter((p) => !own.has(p.name)) : [];
          units.push({ module: m, configuration, runtime: shipped && ships.has(m.path), declared: [...list, ...fill] });
        };
        add('runtimeClasspath', runtime, true);
        add('compileClasspath', [
          ...m.declared.filter((d) => (declarationKind(d.configuration) === 'runtime' && !/RuntimeOnly$|^runtimeOnly$/.test(d.configuration)) || declarationKind(d.configuration) === 'compile'),
          ...projectDeps(m, ['runtime', 'compile'], true, (c) => !/RuntimeOnly$|^runtimeOnly$/.test(c)),
        ]);
        const debug = [...of('debug'), ...projectDeps(m, ['debug'], false)];
        if (debug.length) add('debugRuntimeClasspath', [...runtime, ...debug]);
        const test = [...of('test'), ...projectDeps(m, ['test'], false)];
        if (test.length) add('testRuntimeClasspath', [...runtime, ...debug, ...test]);
        const androidTest = [...of('androidTest'), ...projectDeps(m, ['androidTest'], false)];
        if (androidTest.length) add('androidTestRuntimeClasspath', [...runtime, ...debug, ...androidTest]);
        const tooling = new Map<string, Declared[]>();
        for (const d of of('tooling')) tooling.set(d.configuration, [...(tooling.get(d.configuration) ?? []), d]);
        for (const p of m.projects.filter((x) => declarationKind(x.configuration) === 'tooling')) {
          tooling.set(p.configuration, [...(tooling.get(p.configuration) ?? []), ...elements(byPath.get(p.target)!, false, new Set([m.path]))]);
        }
        // coreLibraryDesugaring is packaged into the app (desugared JDK APIs): it ships.
        for (const [c, list] of [...tooling].sort((a, b) => (a[0] < b[0] ? -1 : 1))) add(c, list, c === 'coreLibraryDesugaring');
      }

      const declaredRepos = gradleRepositories([...(files.settingsFiles ?? []), ...files.buildFiles].map((f) => f.content));
      const graph = createMavenGraphResolver({ ...deps, http: withFailedGraphsAsMissing(declaredRepositoriesHttp(deps.http, declaredRepos.repositories, deps), deps.depsDevBase) });
      const gaps = new Set<string>([...unparsed, ...structural]);
      if (declaredRepos.skipped) gaps.add(`${declaredRepos.skipped} declared repository URL(s) are not known public repositories and were not queried; artifacts only published there are missing`);
      // Identical declaration lists (common across feature modules) are resolved once.
      const results = new Map<string, Promise<MavenGraphResult>>();
      const keyOf = (u: ResolutionUnit) => JSON.stringify(u.declared.map((d) => [d.kind, d.name, d.version ?? '', d.configuration, d.scope, d.excludes]).sort());
      type Agg = { name: string; version: string; direct: boolean; runtime: boolean; via: Set<string>; configurations: Set<string>; chains: string[][] };
      const agg = new Map<string, Agg>();
      // AGP aligns an Android variant's compile and test classpaths with its runtime classpath (dependency constraints:
      // the runtime version is required, the highest still wins). nowinandroid: the app's compile classpath does not see
      // the Firebase convention plugin, so kotlinx-coroutines-guava alone would pick guava 31.0.1-jre; the app's runtime
      // classpath (its baseline) has 31.1-android. Units are pushed runtime-first per module.
      const runtimeVersions = new Map<string, Map<string, string>>(baselineRuntime);
      for (const u0 of units) {
        let u = u0;
        const aligned = u.module.android && !TOOLING_UNIT(u.configuration) && u.configuration !== 'runtimeClasspath' ? runtimeVersions.get(u.module.path) : undefined;
        if (aligned?.size) {
          const constraints: Declared[] = [...aligned].map(([name, version]) => ({
            name, version, configuration: 'runtimeClasspath', kind: 'constraint', excludes: [], scope: 'development', source: 'inline', manifestPath: u.module.buildFile,
          }));
          u = { ...u, declared: [...u.declared, ...constraints] };
        }
        const key = keyOf(u);
        let r = results.get(key);
        if (!r) {
          // The unit decides the scope: every declaration of a shipped classpath is runtime, every other one development.
          const scoped = u.declared.map((d) => ({ ...d, scope: u.runtime ? 'runtime' as const : 'development' as const }));
          r = graph.resolve(scoped);
          results.set(key, r);
        }
        const res = await r;
        for (const g of res.gaps) gaps.add(g);
        if (u.configuration === 'runtimeClasspath' && !runtimeVersions.has(u.module.path)) runtimeVersions.set(u.module.path, new Map(res.packages.map((p) => [p.name, p.version])));
        const flavored = u.module.android && !TOOLING_UNIT(u.configuration);
        for (const p0 of res.packages) {
          const p = flavored ? { ...p0, version: androidFlavor(p0.name, p0.version) } : p0;
          const k = `${p.name}@${p.version}`;
          const a = agg.get(k) ?? { name: p.name, version: p.version, direct: false, runtime: false, via: new Set<string>(), configurations: new Set<string>(), chains: [] };
          a.direct ||= p.direct;
          if (p.introducedBy) a.chains.push(...p.introducedBy);
          a.runtime ||= u.runtime;
          for (const v of p.via) a.via.add(v);
          a.configurations.add(u.configuration);
          agg.set(k, a);
        }
      }
      const manifestOf = new Map<string, string>();
      for (const d of declared) if (d.kind === 'dependency' && !manifestOf.has(d.name)) manifestOf.set(d.name, d.manifestPath);
      const fallback = catalog?.relPath ?? files.buildFiles[0]?.relPath ?? 'build.gradle';
      const packages = [...agg.values()]
        .map((a): GradleResolvedPackage => {
          const via = [...a.via].sort();
          return {
            name: a.name, version: a.version, direct: a.direct, scope: a.runtime ? 'runtime' : 'development', via,
            manifestPath: (a.direct ? manifestOf.get(a.name) : via.map((v) => manifestOf.get(v)).find(Boolean)) ?? fallback,
            configurations: [...a.configurations].sort(),
            ...(!a.direct && a.chains.length ? { introducedBy: shortestChains(a.chains) } : {}),
          };
        })
        .sort((x, y) => (x.name < y.name ? -1 : x.name > y.name ? 1 : x.version < y.version ? -1 : x.version > y.version ? 1 : 0));
      // WP-134 (dogfood nowinandroid: 79 netty triples only Gradle saw): the Android Gradle plugin creates configurations
      // at build time (Unified Test Platform, lint, D8/R8, AAPT2) that no build script declares. They are never resolved
      // statically; say so instead of missing them silently. Their dependencies are build tooling, not the shipped app.
      const androidModules = modules.filter((m) => m.android).length;
      if (androidModules) {
        gaps.add(`${androidModules} Android module${androidModules === 1 ? '' : 's'}: configurations the Android Gradle plugin creates at build time (Unified Test Platform, lint, D8/R8, AAPT2) are not resolved statically; their dependencies are build tooling (e.g. netty in the test platform), not shipped`);
      }
      return { gaps: [...gaps].sort(), packages };
    },
  };
}
