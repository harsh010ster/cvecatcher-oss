import { ManifestParseError } from '../npm/errors.js';
import type {
  EcosystemAdapter, FixCandidate, HttpClient, Logger, ManifestDeclaration, PackageVersion, VersionScheme,
} from '@cvecatcher/contracts';
import { bodyText, RegistryResponseError, selectMinimalSafeUpgrade, type MinimalSafeUpgradeInput } from './upgrade.js';
import { child, children, parseXml, textAt, type XmlElement } from './xml.js';
import { parseToml, type TomlTable, type TomlValue } from '../pypi/toml.js';

export const MAVEN_CENTRAL = 'https://repo1.maven.org/maven2';

export interface MavenAdapterOptions {
  http: HttpClient;
  scheme: VersionScheme;
  logger?: Logger;
  /** Repository base URL (Maven Central by default; point at a mirror/proxy for air-gapped installs). */
  repositoryUrl?: string;
  timeoutMs?: number;
}

/** "groupId:artifactId" -> repository path. Throws on malformed coordinates. */
export function mavenMetadataPath(packageName: string): string {
  const m = /^([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+)$/.exec(packageName);
  if (!m) throw new Error(`maven: invalid coordinates "${packageName}" (expected groupId:artifactId)`);
  return `${m[1]!.replace(/\./g, '/')}/${m[2]!}/maven-metadata.xml`;
}

const PRE_WORD = /(?:^|[.\-_\d])(alpha|beta|milestone|rc|cr|snapshot|preview|ea|dev|incubating)(?=[.\-_\d]|$)/i;
const PRE_LETTER = /(?:^|[.\-_\d])[mab]\d+(?=[.\-_]|$)/i;
const NOT_VARIANT = /^(alpha|beta|rc|cr|m|milestone|snapshot|ea|preview|pre|dev|final|ga|release|sp)\d*$/i;

/**
 * Build-variant qualifier of a Maven version: the trailing "-word" (e.g. guava "-jre"/"-android", byte-buddy "-jdk5"),
 * unless it is a pre-release or release marker. Versions of different variants are different builds, not upgrades.
 */
export function mavenVariant(v: string): string {
  const m = /-([A-Za-z]+\d*)$/.exec(v);
  return m && !NOT_VARIANT.test(m[1]!) ? m[1]!.toLowerCase() : '';
}

export function isMavenPrerelease(v: string): boolean {
  return PRE_WORD.test(v) || PRE_LETTER.test(v);
}

/** Parse maven-metadata.xml into the version list, in document order. */
export function parseMavenMetadata(xml: string): string[] {
  const doc = parseXml(xml);
  const meta = child(doc, 'metadata');
  return children(child(child(meta, 'versioning'), 'versions'), 'version')
    .map((v) => v.text.trim())
    .filter((v) => v !== '');
}

// ---------------------------------------------------------------- manifests
const basename = (p: string) => p.slice(p.lastIndexOf('/') + 1);
const isRange = (v: string) => /^[[(]/.test(v.trim());
/**
 * WP-134 B6: a version that is still a placeholder: `${...}` interpolation we could not complete, or a Maven
 * resource-filtering token (`@project.version@`, spring-boot's integration-test fixture poms) that only the build's
 * resource filtering replaces. Never an exact version (dogfood differential E3: osv-scanner matched the literal).
 */
export function isMavenPlaceholder(v: string): boolean {
  return v.includes('${') || /@[A-Za-z0-9_.-]+@/.test(v);
}
const isConcrete = (v: string) => v !== '' && !isRange(v) && !isMavenPlaceholder(v);

/**
 * A Maven "hard requirement" written as a single-version range, "[2.6.2]", is exactly that version (AndroidX POMs pin
 * their siblings this way; deps.dev returns it as resolvedVersion). Returns the version, or undefined for anything
 * else (a plain version, a real range "[1.0,2.0)", a union, an empty string).
 */
export function mavenHardVersion(v: string): string | undefined {
  const m = /^\s*\[\s*([^,[\]()\s]+)\s*\]\s*$/.exec(v);
  return m ? m[1]! : undefined;
}

/** A concrete version for `resolved`: the plain version, or the version of a hard requirement "[x]". */
const concreteVersion = (v: string): string | undefined => mavenHardVersion(v) ?? (isConcrete(v) ? v : undefined);

function interpolate(value: string, props: Map<string, string>): string {
  let out = value;
  for (let depth = 0; depth < 10 && out.includes('${'); depth++) {
    const next = out.replace(/\$\{([^}]+)\}/g, (m, k: string) => props.get(k) ?? m);
    if (next === out) break;
    out = next;
  }
  return out;
}

function pomProperties(project: XmlElement | undefined): Map<string, string> {
  const props = new Map<string, string>();
  const parent = child(project, 'parent');
  const raw: [string, string | undefined][] = [
    ['project.groupId', textAt(project, 'groupId') ?? textAt(parent, 'groupId')],
    ['project.artifactId', textAt(project, 'artifactId')],
    ['project.version', textAt(project, 'version') ?? textAt(parent, 'version')],
    ['project.parent.groupId', textAt(parent, 'groupId')],
    ['project.parent.artifactId', textAt(parent, 'artifactId')],
    ['project.parent.version', textAt(parent, 'version')],
  ];
  for (const [k, v] of raw) if (v !== undefined) props.set(k, v);
  // Deprecated aliases still found in the wild.
  for (const k of ['groupId', 'artifactId', 'version']) {
    const v = props.get(`project.${k}`);
    if (v !== undefined) { props.set(k, v); props.set(`pom.${k}`, v); }
  }
  for (const p of child(project, 'properties')?.children ?? []) props.set(p.name, p.text.trim());
  return props;
}

interface PomDep { name: string; version: string | undefined; scope: string | undefined }

function readDeps(container: XmlElement | undefined, props: Map<string, string>): PomDep[] {
  return children(child(container, 'dependencies'), 'dependency').flatMap((d) => {
    const g = textAt(d, 'groupId'), a = textAt(d, 'artifactId');
    if (!g || !a) return [];
    const v = textAt(d, 'version');
    return [{ name: `${interpolate(g, props)}:${interpolate(a, props)}`, version: v === undefined ? undefined : interpolate(v, props), scope: textAt(d, 'scope') }];
  });
}

/**
 * pom.xml: <dependencies>, <dependencyManagement> and <properties> (with ${...} interpolation, including
 * project.* and project.parent.*). A dependency without <version> takes it from dependencyManagement; if it is
 * inherited from a parent POM we cannot see, the constraint is "" and `resolved` is omitted.
 * Managed-only entries are emitted with direct=false (they pin transitive versions), except BOM imports.
 */
export function parsePom(manifestPath: string, content: string): ManifestDeclaration[] {
  const doc = parseXml(content);
  const project = child(doc, 'project');
  if (!project) throw new Error(`maven: ${manifestPath} has no <project> root`);
  const props = pomProperties(project);
  const managed = readDeps(child(project, 'dependencyManagement'), props);
  const managedVersion = new Map<string, string>();
  for (const m of managed) if (m.version !== undefined && !managedVersion.has(m.name)) managedVersion.set(m.name, m.version);

  const out = new Map<string, ManifestDeclaration>();
  const add = (name: string, constraint: string, direct: boolean, role?: 'constraint') => {
    if (out.has(name)) return;
    const decl: ManifestDeclaration = { name, constraint, direct, manifestPath, ...(role ? { role } : {}) };
    // A plain Maven version is a "soft requirement" that Maven resolves to exactly that version; "[x]" is a hard one.
    const resolved = concreteVersion(constraint);
    if (resolved !== undefined) decl.resolved = resolved;
    out.set(name, decl);
  };
  for (const d of readDeps(project, props)) add(d.name, d.version ?? managedVersion.get(d.name) ?? '', true);
  // Managed-only entries pin versions of packages pulled in elsewhere; they are constraints, not dependencies (v0.3).
  for (const m of managed) add(m.name, m.version ?? '', m.scope === 'import', m.scope === 'import' ? undefined : 'constraint');
  return [...out.values()].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}

/** One distinct (artifact, version) of a Gradle lockfile with every lock configuration that resolved it. */
export interface GradleLockEntry {
  /** groupId:artifactId */
  name: string;
  version: string;
  /** Lock configurations (e.g. runtimeClasspath, testCompileClasspath), sorted. */
  configurations: string[];
}

/** gradle.lockfile, buildscript-gradle.lockfile and settings-gradle.lockfile (Gradle dependency locking). */
export const GRADLE_LOCKFILE = /(^|\/)(buildscript-|settings-)?gradle\.lockfile$/;
/** Lockfiles of the build's own classpath (plugins), not of a project's dependencies. */
const GRADLE_BUILD_LOCKFILE = /(^|\/)(buildscript-|settings-)gradle\.lockfile$/;

type LockScope = 'runtime' | 'build' | 'development';
const LOCK_SCOPE_RANK: Record<LockScope, number> = { runtime: 3, build: 2, development: 1 };

/**
 * Configurations that only serve tests, benchmarks or debug builds. Tests first: testCompileClasspath is a test path, not
 * a build path. dd-trace-java names them latestDepTestRuntimeClasspath, iastLatestDepTest3CompileClasspath,
 * test_spark24RuntimeClasspath, smokeTestTracerClasspath, latestMuleServices ...
 */
const DEV_LOCK_CONFIG = /^(test|androidTest|testFixtures|jmh|latest[A-Z0-9]|benchmark|debug|baselineProfile)|(Test|Tests|TestFixtures|Jmh|Benchmark|Debug)(?=[A-Z0-9_]|$)/;
/** Configurations only used to compile, process annotations, or run build tooling (static analysis, coverage, compilers). */
const BUILD_LOCK_CONFIG = new RegExp([
  '(^c|C)ompileClasspath$', '(^a|A)nnotationProcessor$', '(^c|C)ompileProtoPath$', 'DependenciesMetadata$', '^(kapt|ksp)',
  '^(classpath|spotbugs|codenarc|checkstyle|pmd|detekt|ktlint|jacoco|zinc|scalaCompilerPlugins|muzzle|errorprone|lint|buildTimeInstrumentationPlugin)',
  'Compiler(Plugin)?Classpath$',
].join('|'));

/**
 * Usage scope of one lock configuration: test-like -> 'development', compile-only / annotation processing / build
 * tooling -> 'build', anything else (runtimeClasspath, releaseRuntimeClasspath, unknown) -> 'runtime'.
 */
export function gradleConfigurationScope(configuration: string): LockScope {
  if (DEV_LOCK_CONFIG.test(configuration)) return 'development';
  if (BUILD_LOCK_CONFIG.test(configuration)) return 'build';
  return 'runtime';
}

/**
 * Scope of a lock line: the strongest scope over its configurations (runtime > build > development). Every line of a
 * buildscript-/settings-gradle.lockfile is the build's own classpath: 'build'.
 */
export function gradleLockScope(configurations: readonly string[], lockfilePath = 'gradle.lockfile'): LockScope {
  if (GRADLE_BUILD_LOCKFILE.test(lockfilePath)) return 'build';
  let best: LockScope | undefined;
  for (const c of configurations) {
    const s = gradleConfigurationScope(c);
    if (best === undefined || LOCK_SCOPE_RANK[s] > LOCK_SCOPE_RANK[best]) best = s;
  }
  return best ?? 'runtime';
}

/**
 * gradle.lockfile: "group:artifact:version=conf1,conf2"; "empty=..." and comments ignored. Returns EVERY distinct
 * (artifact, version): different configurations lock different versions of one artifact, and Gradle's lexical line
 * order puts a patched test version ("4.5.13") before the vulnerable runtime one ("4.5.3"); keeping only the first
 * line hid the runtime version (dogfood round 2, dd-trace-java: 13,907 of 81,730 lock lines). Sorted by name, then
 * version string, for byte-identical output.
 */
export function parseGradleLockfile(content: string): GradleLockEntry[] {
  const out = new Map<string, GradleLockEntry>();
  for (const raw of content.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith('empty=')) continue;
    const eq = line.indexOf('=');
    const coord = eq < 0 ? line : line.slice(0, eq);
    const confs = eq < 0 ? [] : line.slice(eq + 1).split(',').map((c) => c.trim()).filter(Boolean);
    const parts = coord.trim().split(':');
    if (parts.length < 3) continue;
    const [g, a, v] = parts as [string, string, string];
    if (!g || !a || !v) continue;
    const key = `${g}:${a}:${v}`;
    const prev = out.get(key);
    if (prev) prev.configurations.push(...confs);
    else out.set(key, { name: `${g}:${a}`, version: v, configurations: confs });
  }
  const cmp = (x: string, y: string) => (x < y ? -1 : x > y ? 1 : 0);
  return [...out.values()]
    .map((e) => ({ ...e, configurations: [...new Set(e.configurations)].sort(cmp) }))
    .sort((x, y) => cmp(x.name, y.name) || cmp(x.version, y.version));
}

/** The lockfile's entries as declarations (one per artifact AND version), with scope and configurations (contracts v0.4). */
export function gradleLockDeclarations(manifestPath: string, entries: readonly GradleLockEntry[], lockfilePath = manifestPath): ManifestDeclaration[] {
  return entries.map((e) => lockDecl(e, manifestPath, lockfilePath, false));
}

function lockDecl(e: GradleLockEntry, manifestPath: string, lockfilePath: string, direct: boolean): ManifestDeclaration {
  return {
    name: e.name, constraint: e.version, resolved: e.version, direct, manifestPath,
    scope: gradleLockScope(e.configurations, lockfilePath),
    ...(e.configurations.length ? { configuration: e.configurations.join(',') } : {}),
  };
}

/**
 * The version a build script's direct dependency resolves to when the lockfile holds several: the line with the
 * strongest scope (runtimeClasspath over compileClasspath over tests), then the one equal to the declared constraint.
 */
function pickLocked(entries: readonly GradleLockEntry[], constraint: string, lockfilePath: string): GradleLockEntry | undefined {
  let best: GradleLockEntry | undefined;
  const rank = (e: GradleLockEntry) => LOCK_SCOPE_RANK[gradleLockScope(e.configurations, lockfilePath)] * 2 + (e.version === constraint ? 1 : 0);
  for (const e of entries) if (!best || rank(e) > rank(best)) best = e;
  return best;
}

function groupByName(entries: readonly GradleLockEntry[]): Map<string, GradleLockEntry[]> {
  const out = new Map<string, GradleLockEntry[]>();
  for (const e of entries) out.set(e.name, [...(out.get(e.name) ?? []), e]);
  return out;
}

/** Direct "g:a:v" coordinates from build.gradle / build.gradle.kts string notation (best effort). */
function gradleDirectCoords(content: string): Map<string, string> {
  const out = new Map<string, string>();
  const noComments = content.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
  const re = /['"]([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+):([^'"@:\s]+)(?::[^'"@\s]*)?(?:@[^'"\s]+)?['"]/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(noComments))) {
    const name = `${m[1]!}:${m[2]!}`;
    if (!out.has(name)) out.set(name, m[3]!);
  }
  return out;
}

/**
 * Gradle version catalog (gradle/libs.versions.toml, or any *.versions.toml): every [libraries] entry is a direct
 * declaration of the build. Supports "g:a:v", { module | group+name, version = "v" | { ref | strictly | require | prefer } }
 * and version.ref into [versions]. Entries without a version (managed by a platform/BOM) keep an empty constraint and
 * no `resolved`. Artifacts named *-bom are platforms: role 'constraint'. [plugins] are build tooling and are skipped.
 */
export function parseGradleVersionCatalog(manifestPath: string, content: string): ManifestDeclaration[] {
  return sortDecls(gradleCatalogEntries(manifestPath, content).map((e) => e.decl));
}

/** Catalog accessor (libs.netty.codec.http) -> declaration, for reading build scripts. */
export function gradleCatalogIndex(manifestPath: string, content: string): Map<string, ManifestDeclaration> {
  return new Map(gradleCatalogEntries(manifestPath, content).map((e) => [e.alias.replace(/[-_]/g, '.').toLowerCase(), e.decl]));
}

function gradleCatalogEntries(manifestPath: string, content: string): { alias: string; decl: ManifestDeclaration }[] {
  let doc: TomlTable;
  try {
    doc = parseToml(content);
  } catch (e) {
    // A named parse error (a bare Error was retried by Temporal and rendered as "Error: ..." in the gap).
    throw new ManifestParseError(manifestPath, `invalid version catalog: ${e instanceof Error ? e.message.split('\n')[0] : 'unknown'}`);
  }
  const versions = isTable(doc.versions) ? doc.versions : {};
  const pick = (v: TomlValue | undefined): string | undefined => {
    if (typeof v === 'string') return v;
    if (!isTable(v)) return undefined;
    if (typeof v.ref === 'string') return pick(versions[v.ref]);
    for (const k of ['strictly', 'require', 'prefer'] as const) if (typeof v[k] === 'string') return v[k] as string;
    return undefined;
  };
  const out: { alias: string; decl: ManifestDeclaration }[] = [];
  const libraries = isTable(doc.libraries) ? doc.libraries : {};
  for (const [alias, lib] of Object.entries(libraries)) {
    let name: string | undefined;
    let version: string | undefined;
    if (typeof lib === 'string') {
      const [g, a, v] = lib.split(':');
      if (g && a) { name = `${g}:${a}`; version = v; }
    } else if (isTable(lib)) {
      name = typeof lib.module === 'string' ? lib.module : typeof lib.group === 'string' && typeof lib.name === 'string' ? `${lib.group}:${lib.name}` : undefined;
      version = pick(lib.version);
    }
    if (!name || name.split(':').length !== 2) continue;
    const constraint = version ?? '';
    const concrete = version ? concreteVersion(version) : undefined;
    const resolved = concrete && !/[+$]|latest\./.test(concrete) ? concrete : undefined;
    out.push({ alias, decl: {
      name, constraint, direct: true, manifestPath,
      ...(resolved ? { resolved } : {}),
      ...(/-bom$/.test(name.split(':')[1]!) ? { role: 'constraint' as const } : {}),
    } });
  }
  return out;
}

function isTable(v: TomlValue | undefined): v is TomlTable {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function sortDecls(d: ManifestDeclaration[]) {
  const cmp = (x: string, y: string) => (x < y ? -1 : x > y ? 1 : 0);
  return d.sort((a, b) => cmp(a.name, b.name) || Number(b.direct) - Number(a.direct) || cmp(a.resolved ?? '', b.resolved ?? ''));
}

// ---------------------------------------------------------------- adapter
export class MavenAdapter implements EcosystemAdapter {
  readonly key = 'maven' as const;
  private readonly repo: string;
  constructor(private readonly opts: MavenAdapterOptions) {
    this.repo = (opts.repositoryUrl ?? MAVEN_CENTRAL).replace(/\/+$/, '');
  }

  parseManifest(manifestPath: string, content: string, lockfile?: { path: string; content: string }): ManifestDeclaration[] {
    const base = basename(manifestPath);
    const lockPath = lockfile?.path ?? '';
    const locked = lockfile && GRADLE_LOCKFILE.test(lockfile.path) ? groupByName(parseGradleLockfile(lockfile.content)) : undefined;

    if (base.endsWith('.versions.toml')) return parseGradleVersionCatalog(manifestPath, content);
    if (GRADLE_LOCKFILE.test(base)) return sortDecls(gradleLockDeclarations(manifestPath, parseGradleLockfile(content)));
    if (base === 'build.gradle' || base === 'build.gradle.kts') {
      const direct = gradleDirectCoords(content);
      const out: ManifestDeclaration[] = [];
      for (const [name, constraint] of direct) {
        const entries = locked?.get(name);
        const pick = entries && pickLocked(entries, constraint, lockPath);
        if (pick) {
          // The declared artifact is direct in the version its production classpath resolves; other locked versions
          // of it (test configurations) are reported too, as transitive.
          // The build-script declaration keeps its own shape (constraint as written, resolved from the lock); scope and
          // configurations live on the lockfile's declarations.
          out.push({ name, constraint, resolved: pick.version, direct: true, manifestPath });
          for (const e of entries!) if (e !== pick) out.push(lockDecl(e, manifestPath, lockPath, false));
          continue;
        }
        const concrete = concreteVersion(constraint);
        const resolved = concrete && !concrete.includes('$') && !/[+]|latest\./.test(concrete) ? concrete : undefined;
        out.push(resolved === undefined ? { name, constraint, direct: true, manifestPath } : { name, constraint, resolved, direct: true, manifestPath });
      }
      for (const [name, entries] of locked ?? []) if (!direct.has(name)) for (const e of entries) out.push(lockDecl(e, manifestPath, lockPath, false));
      return sortDecls(out);
    }
    if (base === 'pom.xml' || base.endsWith('.pom')) {
      const decls = parsePom(manifestPath, content);
      if (locked) {
        for (const d of decls) {
          const entries = locked.get(d.name);
          const pick = entries && pickLocked(entries, d.constraint, lockPath);
          if (pick) d.resolved = pick.version;
        }
      }
      return decls;
    }
    throw new Error(`maven: unsupported manifest ${base} (expected pom.xml, build.gradle[.kts], *.versions.toml or [buildscript-|settings-]gradle.lockfile)`);
  }

  async listVersions(packageName: string): Promise<PackageVersion[]> {
    const url = `${this.repo}/${mavenMetadataPath(packageName)}`;
    const res = await this.opts.http.request({ method: 'GET', url, headers: { accept: 'application/xml' }, timeoutMs: this.opts.timeoutMs ?? 30_000 });
    if (res.status === 404) {
      this.opts.logger?.debug('maven: artifact not found', { packageName });
      return [];
    }
    if (res.status !== 200) throw new RegistryResponseError('maven', res.status, url);
    const seen = new Set<string>();
    // maven-metadata.xml carries no per-version publish dates, so publishedAt is omitted.
    return parseMavenMetadata(bodyText(res.body)).filter((v) => !seen.has(v) && !!seen.add(v)).map((version) => ({ version }));
  }

  /** Maven Central has no structured release notes; returns "" (allowed by the contract). */
  async releaseNotes(_packageName: string, _from: string, _to: string): Promise<string> {
    return '';
  }

  async minimalSafeUpgrade(input: MinimalSafeUpgradeInput): Promise<FixCandidate | null> {
    // Stay on the same build variant (guava 30.1.1-jre must never "upgrade" to 33.7.2-android; dogfood D5).
    const variant = mavenVariant(input.currentVersion);
    const versions = (await this.listVersions(input.packageName)).filter((v) => mavenVariant(v.version) === variant);
    return selectMinimalSafeUpgrade({ ecosystem: 'maven', scheme: this.opts.scheme, isPrerelease: isMavenPrerelease }, versions, input);
  }
}
