import type { ManifestDeclaration } from '@cvecatcher/contracts';
import { parseToml } from '../pypi/toml.js';

/**
 * Static reading of Gradle build scripts (build.gradle / build.gradle.kts). Never executes the build: a build script
 * is code, and running a customer's build is arbitrary code execution. Recognises the common declaration shapes:
 *
 *   implementation(libs.netty.codec)            implementation libs.netty.codec            (version-catalog accessors)
 *   implementation("g:a:1.2.3")                 implementation 'g:a:1.2.3'                 (string coordinates)
 *   implementation(platform(libs.x.bom))        implementation(enforcedPlatform("g:a:v"))  (platforms / BOMs)
 *   implementation(libs.guice) { exclude("com.google.guava", "guava") }                    (exclusions, also group =/module =)
 *   constraints { implementation(libs.kotlin.stdlib) }                                     (dependency constraints)
 *
 * Anything else (variables, string templates, custom DSLs, convention plugins) is not understood and is reported by
 * the caller as a coverage gap rather than guessed.
 */
export interface GradleDependency {
  /** groupId:artifactId */
  name: string;
  /** Exact or requested version, if known from the script or the catalog. */
  version?: string;
  /** e.g. implementation, api, runtimeOnly, testImplementation. */
  configuration: string;
  kind: 'dependency' | 'constraint' | 'platform';
  /** [group, module?] pairs excluded from this dependency's subtree. */
  excludes: [string, string | undefined][];
  /** 'development' for test / compile-only configurations. */
  scope: 'runtime' | 'development';
  /** Where the version is declared: the version catalog (via a libs.* accessor) or inline in the build script. */
  source: 'catalog' | 'inline';
}

/** Catalog accessor key: `libs.netty.codec.http` and alias `netty-codec-http` both become `netty.codec.http`. */
export function catalogAccessor(alias: string): string {
  return alias.replace(/[-_]/g, '.').toLowerCase();
}

/** Builds accessor -> declaration from parsed version-catalog declarations and their aliases. */
export type CatalogIndex = Map<string, ManifestDeclaration>;

/**
 * Catalog `[bundles]`: bundle accessor (`androidx.compose.ui.test`) -> library accessors it expands to
 * (WP-58, dogfood nowinandroid: `api(libs.bundles.androidx.compose.ui.test)` was a "not understood" gap).
 */
export type CatalogBundles = Map<string, string[]>;

/** The `[bundles]` table of a version catalog (an unreadable catalog has none: its libraries are reported elsewhere). */
export function gradleCatalogBundles(content: string): CatalogBundles {
  let doc;
  try { doc = parseToml(content); } catch { return new Map(); }
  const table = doc['bundles'];
  const out: CatalogBundles = new Map();
  if (!table || typeof table !== 'object' || Array.isArray(table)) return out;
  for (const [alias, libs] of Object.entries(table)) {
    if (Array.isArray(libs) && libs.every((l): l is string => typeof l === 'string')) out.set(catalogAccessor(alias), libs.map(catalogAccessor));
  }
  return out;
}

/**
 * Configurations that never ship: tests (incl. Android unitTest/androidTest variants such as testDemoDebugImplementation
 * or demoAndroidTestImplementation), debug and benchmark build types (incl. flavor variants such as demoDebugImplementation),
 * compile-only/annotation processing, and build tooling (lint checks, buildscript classpath, compiler plugins).
 * contracts has no 'build' scope yet, so build tooling is 'development' (WP-32; dogfood nowinandroid: 114 of 117 matches).
 */
const DEV_CONFIG = new RegExp([
  '^(test|androidTest|testFixtures|integrationTest|functionalTest|jmh|compileOnly|annotationProcessor|kapt|ksp|detekt|lint|debug|benchmark|baselineProfile|classpath|kotlinCompilerPluginClasspath|androidLintTool|screenshotTest)',
  '(Test|UnitTest|AndroidTest|TestFixtures|ScreenshotTest)(Implementation|Api|CompileOnly|RuntimeOnly|AnnotationProcessor)$',
  '(Debug|Benchmark)(Implementation|Api|CompileOnly|RuntimeOnly)$',
  '(CompileOnly|AnnotationProcessor|LintChecks)$',
].join('|'));

export function configurationScope(configuration: string): 'runtime' | 'development' {
  return DEV_CONFIG.test(configuration) ? 'development' : 'runtime';
}

// configuration ( platform( <ref> ) ) | configuration <ref>   (string refs may contain ${...} templates)
const DECL = /^\s*([a-zA-Z][\w]*)\s*(?:\(\s*)?(?:(platform|enforcedPlatform)\s*\(\s*)?(libs(?:\.[A-Za-z_][\w]*)+|"(?:[^"\n$]|\$\{[^}\n]*\}|\$\w)+"|'[^'\n]+')\s*\)?\s*\)?\s*(\{)?/;
const EXCLUDE = /exclude\s*\(?\s*(?:group\s*[=:]\s*)?["']([^"']+)["']\s*(?:,\s*(?:module\s*[=:]\s*)?["']([^"']+)["'])?/g;
const NOT_CONFIG = new Set(['id', 'alias', 'plugin', 'apply', 'classpath', 'include', 'project', 'files', 'maven', 'url', 'version', 'kotlin', 'exclude', 'because', 'force']);

/**
 * Version variables a build script can reference: gradle.properties entries plus `val x = "1.2"`,
 * `extra["x"] = "1.2"`, `ext.x = '1.2'`, `def x = '1.2'` and `x = '1.2'` inside `ext { }` (some
 * projects use `${property("netty.version")}` with gradle.properties).
 */
export function gradleVariables(script: string, properties: string[] = []): Map<string, string> {
  const vars = new Map<string, string>();
  for (const p of properties) {
    for (const line of p.split('\n')) {
      const m = /^\s*([\w.-]+)\s*[=:]\s*(\S.*?)\s*$/.exec(line);
      if (m && !line.trim().startsWith('#') && !line.trim().startsWith('!')) vars.set(m[1]!, m[2]!);
    }
  }
  const src = stripComments(script);
  const patterns = [
    /\b(?:val|var|def)\s+(\w+)\s*(?::\s*String\s*)?=\s*["']([^"'$\n]+)["']/g,
    /\bextra\[\s*["']([\w.-]+)["']\s*\]\s*=\s*["']([^"'$\n]+)["']/g,
    /\bext\.([\w]+)\s*=\s*["']([^"'$\n]+)["']/g,
    /\bval\s+(\w+)\s+by\s+extra\s*\(\s*["']([^"'$\n]+)["']\s*\)/g,
  ];
  for (const re of patterns) for (const m of src.matchAll(re)) vars.set(m[1]!, m[2]!);
  const ext = /\bext\s*\{([^}]*)\}/g;
  for (const block of src.matchAll(ext)) for (const m of block[1]!.matchAll(/(\w+)\s*=\s*["']([^"'$\n]+)["']/g)) vars.set(m[1]!, m[2]!);
  return vars;
}

/** Substitutes ${property("k")}, ${project.property("k")}, ${extra["k"]}, ${k} and $k; unknown references stay. */
export function interpolateGradle(s: string, vars: Map<string, string>): string {
  const get = (k: string, whole: string) => vars.get(k) ?? whole;
  return s
    .replace(/\$\{\s*(?:(?:root)?[pP]roject\.)?(?:property|findProperty)\(\s*["']([\w.-]+)["']\s*\)\s*(?:as\s+String\s*)?(?:!!)?\s*\}/g, (w, k: string) => get(k, w))
    .replace(/\$\{\s*(?:(?:root)?[pP]roject\.)?(?:extra|ext)\[\s*["']([\w.-]+)["']\s*\](?:\s*as\s+String)?\s*\}/g, (w, k: string) => get(k, w))
    .replace(/\$\{\s*(?:(?:root)?[pP]roject\.)?(?:ext\.)?([A-Za-z_][\w.]*)\s*\}/g, (w, k: string) => get(k, w))
    .replace(/\$([A-Za-z_]\w*)/g, (w, k: string) => get(k, w));
}

export function parseGradleBuild(content: string, catalog: CatalogIndex, vars: Map<string, string> = new Map(), bundles: CatalogBundles = new Map()): GradleDependency[] {
  return parseGradleBuildDetailed(content, catalog, vars, bundles).dependencies;
}

/** Dependency-like calls that are local modules or files, not external coordinates: never a coverage gap. */
const LOCAL_REF = /^\s*[a-zA-Z]\w*\s*[( ]\s*(?:(?:platform|enforcedPlatform)\s*\(\s*)?(projects\.|project\s*\(|files\s*\(|fileTree\s*\(|gradleApi\s*\(|localGroovy\s*\(|gradleTestKit\s*\(|kotlin\s*\()/;
const DECL_LIKE = /^\s*([a-zA-Z]\w*)\s*[( ]\s*\S/;
/**
 * Project dependencies, `implementation(projects.core.data)` (type-safe accessor), `api(project(":core:data"))`,
 * `testImplementation(project(path = ":x"))`, also wrapped in platform()/testFixtures().
 */
const PROJECT_DEP = /^\s*([a-zA-Z]\w*)\s*[( ]\s*(?:(platform|enforcedPlatform|testFixtures)\s*\(\s*)?(?:projects((?:\.[A-Za-z_]\w*)+)|project\s*\(\s*(?:path\s*[=:]\s*)?["']([^"']+)["'])/;

/** A dependency on another project of the same build. */
export interface GradleProjectDependency {
  configuration: string;
  /** `accessor` = type-safe accessor after `projects.` (core.screenshotTesting); `path` = Gradle path (:core:data). */
  ref: { accessor: string } | { path: string };
  /** testFixtures(project(...)) / platform(project(...)). */
  variant?: 'testFixtures' | 'platform';
}

/**
 * parseGradleBuild plus the configurations of declarations it did NOT understand (custom DSLs, bundles, string templates
 * without a known variable...), so callers report them as coverage gaps instead of silently missing them.
 * Only configuration names are returned, never the source line (build scripts are customer source code).
 */
export function parseGradleBuildDetailed(
  content: string, catalog: CatalogIndex, vars: Map<string, string> = new Map(), bundles: CatalogBundles = new Map(),
): { dependencies: GradleDependency[]; unrecognized: string[]; projects: GradleProjectDependency[] } {
  const lines = stripComments(content).split('\n');
  const out: GradleDependency[] = [];
  const projects: GradleProjectDependency[] = [];
  const unrecognized: string[] = [];
  let depth = 0;
  let dependenciesDepth: number | null = null;
  let constraintsDepth: number | null = null;
  let buildscriptDepth: number | null = null;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (/^buildscript\s*\{/.test(trimmed) && buildscriptDepth === null) buildscriptDepth = depth;
    if (/^dependencies\s*\{/.test(trimmed) && dependenciesDepth === null && buildscriptDepth === null) dependenciesDepth = depth;
    if (/^constraints\s*\{/.test(trimmed) && dependenciesDepth !== null && constraintsDepth === null) constraintsDepth = depth;

    const inDeps = dependenciesDepth !== null && depth > dependenciesDepth;
    const m = inDeps ? DECL.exec(line) : null;
    if (m && !NOT_CONFIG.has(m[1]!) && m[1] !== 'constraints' && m[1] !== 'dependencies') {
      const [, configuration, platform, ref, block] = m;
      const coords = resolveRefs(ref!, catalog, vars, bundles);
      if (coords) {
        const excludes: [string, string | undefined][] = [];
        if (block) {
          // Collect the exclusion block (balanced braces from this line).
          let d = 0;
          let j = i;
          for (; j < lines.length; j++) {
            const l = lines[j]!;
            for (const e of l.matchAll(EXCLUDE)) excludes.push([e[1]!, e[2]]);
            d += count(l, '{') - count(l, '}');
            if (d <= 0) break;
          }
        }
        for (const coord of coords) {
          out.push({
            name: coord.name,
            ...(coord.version ? { version: coord.version } : {}),
            configuration: configuration!,
            kind: platform ? 'platform' : constraintsDepth !== null && depth > constraintsDepth ? 'constraint' : 'dependency',
            excludes: [...excludes],
            scope: configurationScope(configuration!),
            source: ref!.startsWith('libs.') ? 'catalog' : 'inline',
          });
        }
      } else if (!NOT_CONFIG.has(m[1]!)) {
        unrecognized.push(m[1]!);
      }
    } else if (inDeps && constraintsDepth === null && PROJECT_DEP.test(line)) {
      const pm = PROJECT_DEP.exec(line)!;
      if (!NOT_CONFIG.has(pm[1]!)) {
        projects.push({
          configuration: pm[1]!,
          ref: pm[3] ? { accessor: pm[3].slice(1) } : { path: pm[4]! },
          ...(pm[2] === 'testFixtures' ? { variant: 'testFixtures' as const } : pm[2] ? { variant: 'platform' as const } : {}),
        });
      }
    } else if (inDeps && constraintsDepth === null) {
      const d = DECL_LIKE.exec(line);
      if (d && isConfigurationName(d[1]!) && !LOCAL_REF.test(line)) unrecognized.push(d[1]!);
    }

    depth += count(line, '{') - count(line, '}');
    if (constraintsDepth !== null && depth <= constraintsDepth) constraintsDepth = null;
    if (dependenciesDepth !== null && depth <= dependenciesDepth) dependenciesDepth = null;
    if (buildscriptDepth !== null && depth <= buildscriptDepth) buildscriptDepth = null;
  }
  return { dependencies: out, unrecognized, projects };
}

/** Standard and Android-variant configuration names (implementation, api, kapt, testDemoDebugImplementation, ...). */
function isConfigurationName(n: string): boolean {
  return /^(implementation|api|compileOnly|runtimeOnly|annotationProcessor|kapt|ksp|lintChecks|coreLibraryDesugaring)$/.test(n)
    || /(Implementation|Api|CompileOnly|RuntimeOnly|AnnotationProcessor)$/.test(n);
}

/**
 * Convention plugins (build-logic / buildSrc Kotlin or Groovy sources, WP-32): the dependencies they add to every module
 * that applies them, through the version catalog API:
 *   add("implementation", libs.findLibrary("x").get())        "implementation"(libs.findLibrary("x").get())
 *   implementation(libs.findLibrary("x").get())               add("implementation", platform(libs.findLibrary("bom").get()))
 * Bundles (findBundle) expand to their libraries; anything else is returned as `unrecognized` configuration names.
 */
export function parseConventionPlugin(content: string, catalog: CatalogIndex, bundles: CatalogBundles = new Map()): { dependencies: GradleDependency[]; unrecognized: string[] } {
  const src = stripComments(content);
  const dependencies: GradleDependency[] = [];
  const unrecognized: string[] = [];
  const call = /(?:\badd\s*\(\s*"(\w+)"\s*,|"(\w+)"\s*\(|\b(\w+)\s*\()\s*(platform|enforcedPlatform)?\s*\(?\s*libs\.find(Library|Bundle)\(\s*"([^"]+)"\s*\)/g;
  for (const m of src.matchAll(call)) {
    const configuration = m[1] ?? m[2] ?? m[3]!;
    const decls = m[5] === 'Bundle' ? bundleDeclarations(catalogAccessor(m[6]!), catalog, bundles) : [catalog.get(catalogAccessor(m[6]!))];
    if (!decls || !decls.length || decls.some((d) => !d)) { unrecognized.push(configuration); continue; }
    for (const d of decls as ManifestDeclaration[]) {
      dependencies.push({
        name: d.name,
        ...(d.resolved ? { version: d.resolved } : {}),
        configuration,
        kind: m[4] ? 'platform' : 'dependency',
        excludes: [],
        scope: configurationScope(configuration),
        source: 'catalog',
      });
    }
  }
  return { dependencies, unrecognized };
}

/** The library declarations of a catalog bundle; undefined when the bundle or one of its libraries is unknown. */
function bundleDeclarations(accessor: string, catalog: CatalogIndex, bundles: CatalogBundles): ManifestDeclaration[] | undefined {
  const libs = bundles.get(accessor);
  if (!libs) return undefined;
  const decls = libs.map((l) => catalog.get(l));
  return decls.every((d): d is ManifestDeclaration => d !== undefined) ? decls : undefined;
}

function resolveRefs(ref: string, catalog: CatalogIndex, vars: Map<string, string>, bundles: CatalogBundles): { name: string; version?: string }[] | null {
  const toCoord = (d: ManifestDeclaration) => (d.resolved ? { name: d.name, version: d.resolved } : { name: d.name });
  if (ref.startsWith('libs.bundles.')) {
    const decls = bundleDeclarations(ref.slice('libs.bundles.'.length).toLowerCase(), catalog, bundles);
    return decls ? decls.map(toCoord) : null;
  }
  if (ref.startsWith('libs.')) {
    const d = catalog.get(ref.slice(5).toLowerCase());
    return d ? [toCoord(d)] : null;
  }
  const one = resolveRef(ref, vars);
  return one ? [one] : null;
}

function resolveRef(ref: string, vars: Map<string, string>): { name: string; version?: string } | null {
  const parts = interpolateGradle(ref.slice(1, -1), vars).split(':');
  if (parts.length < 2) return null;
  const [g, a, v] = parts;
  if (!g || !a || g.includes('$') || a.includes('$')) return null;
  // An unresolved version variable leaves the version unknown: the resolver reports it as a coverage gap.
  return v && !v.includes('$') ? { name: `${g}:${a}`, version: v.split('@')[0]! } : { name: `${g}:${a}` };
}

function count(s: string, ch: string): number {
  let n = 0;
  for (const c of s) if (c === ch) n++;
  return n;
}

/** Removes // and block comments, keeping line structure (braces inside comments must not count). */
function stripComments(src: string): string {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
    .split('\n')
    .map((l) => l.replace(/(^|[^:"'])\/\/.*$/, '$1'))
    .join('\n');
}
