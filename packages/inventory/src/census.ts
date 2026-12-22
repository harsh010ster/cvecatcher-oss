/**
 * Manifest census (WP-42, dogfood round 2 issue 2: "no silent gaps").
 *
 * After the SBOM is built (cdxgen + reconcile + Go/Gradle/Maven + vendored), walk the checkout for every manifest or
 * lockfile name we know about. A file that no component was attributed to becomes a named coverage gap, e.g.
 * "build.sbt: sbt builds are not inventoried yet" or "renv.lock: R (CRAN) dependencies are not inventoried yet (96 entries)".
 * This is what makes "0 findings" honest on stacks we cannot read yet (sbt, Clojure, Haskell, R, Pub, SwiftPM,
 * CocoaPods, bun.lockb, Dockerfiles), and catches a supported lockfile whose packages silently went missing.
 *
 * WP-69 adds a catch-all (CATCHALL_RULES, researched from osv-scalibr, syft, cdxgen, Renovate and GitHub's dependency
 * graph; see the section below): a dependency file of a format we have no rule for is named as "<path>: <format>
 * (<tool family>) is not inventoried by cvecatcher", so it is read, named, or handled by a reader with its own gap.
 *
 * A directory a read requirements/lock file installs as a local path project (`-e ./dir`, `file:./dir`, lockfile
 * directory sources) is covered: its pyproject.toml/setup.py/setup.cfg is not a gap; `onCovered` gets a note naming the file.
 *
 * The walk uses the same skip dirs and exclusions as reconcile, and stays one pass over the checkout. Files are read only to count entries (so the gap shows
 * the scale, and an empty lockfile is not a gap). Pure apart from file reads; output is sorted and deterministic.
 */
import { readdir, readFile, stat } from 'node:fs/promises';
import { join, posix, relative, sep } from 'node:path';
import { ECOSYSTEM_INFO, type Ecosystem, type Sbom } from '@cvecatcher/contracts';
import { DEFAULT_SKIP_DIRS, isDevTreePath } from './reconcile.js';

export interface CensusRule {
  /** Stable key, used in tests and logs. */
  key: string;
  /** Repo-relative path predicate. */
  matches(relPath: string): boolean;
  /** Why the file is not covered, e.g. "sbt builds are not inventoried yet". */
  reason: string;
  /**
   * Set for manifests we DO inventory: a component of this ecosystem anywhere in the file's directory tree counts
   * as attribution (lockfile parsers attribute packages to the sibling/workspace manifests). Absent = the rule is for
   * an unsupported manifest, and only a component attributed to the file itself counts.
   */
  ecosystem?: Ecosystem;
  /** cdxgen project type this manifest belongs to, when that type is excluded from cdxgen (see CDXGEN_EXCLUDED_TYPES). */
  cdxgenType?: string;
  /**
   * Number of dependency entries, when cheap to count; 0 = nothing to inventory (no gap); undefined = unknown.
   * `content` is undefined when the file could not be read (binary or too large).
   */
  count?(content: string | undefined, relPath: string): number | undefined;
  /** False = the file is not a manifest after all (e.g. a DESCRIPTION without a Package: field). */
  accept?(content: string | undefined, relPath: string, siblings: ReadonlySet<string>): boolean;
  /**
   * The file is read by a dedicated cvecatcher reader that names its own gaps (Gradle, sbt, Go workspaces).
   * The rule exists so the catch-all never claims the file; it never produces a census finding and never reads the file.
   */
  handledBy?: string;
  /**
   * A catch-all rule ("unrecognised dependency file"): a format other tools read and cvecatcher does not.
   * Findings in a development tree (DEV_TREE_DIRS) are still reported, labelled as such.
   */
  catchAll?: boolean;
}

const base = (p: string) => p.slice(p.lastIndexOf('/') + 1);
const dirOf = (p: string) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '');
const named = (...names: string[]) => (p: string) => names.includes(base(p));
const lines = (c: string | undefined) => (c ?? '').split(/\r?\n/);
const countLines = (re: RegExp) => (c: string | undefined) => (c === undefined ? undefined : lines(c).filter((l) => re.test(l)).length);
function json(c: string | undefined): unknown {
  if (c === undefined) return undefined;
  try { return JSON.parse(c); } catch { return undefined; }
}
const keysOf = (v: unknown) => (v && typeof v === 'object' && !Array.isArray(v) ? Object.keys(v).length : 0);

/** Lines of a top-level YAML-ish section ("PODS:" / "packages:") until the next top-level key. */
function section(c: string | undefined, header: string): string[] {
  const out: string[] = [];
  let inside = false;
  for (const l of lines(c)) {
    if (/^\S/.test(l)) { inside = l.trimEnd() === header; continue; }
    if (inside) out.push(l);
  }
  return out;
}

/** External images referenced by FROM (stage aliases and scratch are not images). */
export function dockerfileImages(content: string): string[] {
  const stages = new Set<string>();
  const images = new Set<string>();
  for (const raw of lines(content)) {
    const m = /^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?/i.exec(raw);
    if (!m) continue;
    const ref = m[1]!;
    if (ref.toLowerCase() !== 'scratch' && !stages.has(ref.toLowerCase())) images.add(ref);
    if (m[2]) stages.add(m[2].toLowerCase());
  }
  return [...images].sort();
}

/**
 * Manifests and lockfiles the census has a dedicated rule for (WP-42, Wave 6 C). Order only matters for overlapping
 * predicates (first wins); the WP-69 guard test checks that no two rules of CENSUS_RULES match the same file.
 */
export const KNOWN_RULES: readonly CensusRule[] = [
  // ---- not inventoried yet (no reader, or the cdxgen type is excluded because it needs a toolchain)
  { key: 'sbt', matches: named('build.sbt'), reason: 'sbt builds are not inventoried yet', cdxgenType: 'sbt' },
  { key: 'deps.edn', matches: named('deps.edn'), reason: 'Clojure deps.edn dependencies are not inventoried yet', cdxgenType: 'clojure' },
  { key: 'project.clj', matches: named('project.clj'), reason: 'Leiningen (Clojure) dependencies are not inventoried yet', cdxgenType: 'clojure' },
  { key: 'shadow-cljs', matches: named('shadow-cljs.edn'), reason: 'shadow-cljs (ClojureScript) dependencies are not inventoried yet', cdxgenType: 'clojure' },
  { key: 'cabal', matches: (p) => /\.cabal$/.test(base(p)), reason: 'Haskell (Cabal) packages are not inventoried yet', cdxgenType: 'haskell' },
  { key: 'stack.yaml', matches: named('stack.yaml'), reason: 'Haskell Stack builds are not inventoried yet', cdxgenType: 'haskell' },
  {
    key: 'cabal.project.freeze', matches: named('cabal.project.freeze'), reason: 'Haskell (Hackage) pins are not inventoried yet', cdxgenType: 'haskell',
    count: countLines(/\bany\.[^\s]+\s*==/),
  },
  {
    key: 'renv.lock', matches: named('renv.lock'), reason: 'R (CRAN) dependencies are not inventoried yet',
    count: (c) => { const j = json(c) as { Packages?: unknown } | undefined; return j ? keysOf(j.Packages) : undefined; },
  },
  { key: 'packrat.lock', matches: (p) => /(^|\/)packrat\/packrat\.lock$/.test(p), reason: 'R (packrat) dependencies are not inventoried yet', count: countLines(/^Package:/) },
  {
    key: 'DESCRIPTION', matches: named('DESCRIPTION'), reason: 'R package dependencies (DESCRIPTION) are not inventoried yet',
    accept: (c) => /^Package:\s*\S/m.test(c ?? ''),
  },
  {
    key: 'pubspec.lock', matches: named('pubspec.lock'), reason: 'Dart/Flutter (Pub) packages are not inventoried yet', cdxgenType: 'dart',
    count: (c) => (c === undefined ? undefined : section(c, 'packages:').filter((l) => /^ {2}\S.*:\s*$/.test(l)).length),
  },
  {
    key: 'Package.resolved', matches: named('Package.resolved'), reason: 'SwiftPM pins are not inventoried yet', cdxgenType: 'swift',
    count: (c) => {
      const j = json(c) as { pins?: unknown[]; object?: { pins?: unknown[] } } | undefined;
      return j ? (j.pins ?? j.object?.pins ?? []).length : undefined;
    },
  },
  {
    key: 'Package.swift', matches: named('Package.swift'), reason: 'SwiftPM manifest without Package.resolved; Swift dependencies are not inventoried', cdxgenType: 'swift',
    // With a Package.resolved next to it, that file carries the gap; a manifest without dependencies is not one.
    accept: (c, p, siblings) => !siblings.has(join(dirOf(p), 'Package.resolved').split(sep).join('/')) && /\.package\s*\(/.test(c ?? ''),
  },
  {
    key: 'Podfile.lock', matches: named('Podfile.lock'), reason: 'CocoaPods pods are not inventoried yet', cdxgenType: 'cocoa',
    count: (c) => (c === undefined ? undefined : section(c, 'PODS:').filter((l) => /^ {2}- /.test(l)).length),
  },
  { key: 'Cartfile.resolved', matches: named('Cartfile.resolved'), reason: 'Carthage dependencies are not inventoried yet', count: countLines(/^\s*(github|git|binary)\s/) },
  {
    key: 'bun.lockb', matches: named('bun.lockb'), reason: 'binary bun.lockb lockfiles are not read (only package.json ranges are known; bun >= 1.2 can write a text bun.lock)',
    accept: (_c, p, siblings) => !['bun.lock', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml'].some((n) => siblings.has(dirOf(p) ? `${dirOf(p)}/${n}` : n)),
  },
  {
    key: 'Dockerfile', matches: (p) => /^(Dockerfile|Containerfile)(\.[^/]+)?$|\.(Dockerfile|dockerfile)$/.test(base(p)),
    reason: 'container base images are not inventoried yet',
    count: (c) => (c === undefined ? undefined : dockerfileImages(c).length),
  },
  { key: 'conan', matches: named('conanfile.txt', 'conanfile.py', 'conan.lock'), reason: 'Conan (C/C++) dependencies are not inventoried yet' },
  { key: 'vcpkg', matches: named('vcpkg.json'), reason: 'vcpkg (C/C++) dependencies are not inventoried yet' },
  { key: 'flake.lock', matches: named('flake.lock'), reason: 'Nix flake inputs are not inventoried yet', count: (c) => { const j = json(c) as { nodes?: unknown } | undefined; return j ? Math.max(0, keysOf(j.nodes) - 1) : undefined; } },

  // ---- inventoried: a gap only if this lockfile's packages are missing from the SBOM altogether
  { key: 'Gemfile.lock', matches: named('Gemfile.lock'), ecosystem: 'rubygems', reason: 'no gems were inventoried from this lockfile', count: countLines(/^ {4}[^\s(]+ \(/) },
  { key: 'Cargo.lock', matches: named('Cargo.lock'), ecosystem: 'cargo', reason: 'no crates were inventoried from this lockfile', count: countLines(/^\[\[package\]\]/) },
  {
    key: 'composer.lock', matches: named('composer.lock'), ecosystem: 'composer', reason: 'no Composer packages were inventoried from this lockfile',
    count: (c) => { const j = json(c) as { packages?: unknown[]; 'packages-dev'?: unknown[] } | undefined; return j ? (j.packages?.length ?? 0) + (j['packages-dev']?.length ?? 0) : undefined; },
  },
  { key: 'mix.lock', matches: named('mix.lock'), ecosystem: 'hex', reason: 'no Hex packages were inventoried from this lockfile', count: countLines(/^\s+"[^"]+":\s*\{/) },
  { key: 'go.mod', matches: named('go.mod'), ecosystem: 'go', reason: 'no Go modules were inventoried from this go.mod', count: countRequires },
  { key: 'gradle.lockfile', matches: named('gradle.lockfile'), ecosystem: 'maven', reason: 'no Maven artifacts were inventoried from this lockfile', count: countLines(/^[^#\s][^:\s]*:[^:\s]+:[^=\s]+=/) },
  {
    key: 'packages.lock.json', matches: (p) => /^packages(\.[^/]+)?\.lock\.json$/.test(base(p)), ecosystem: 'nuget', reason: 'no NuGet packages were inventoried from this lockfile',
    count: (c) => { const j = json(c) as { dependencies?: Record<string, unknown> } | undefined; return j ? Object.values(j.dependencies ?? {}).reduce<number>((n, v) => n + keysOf(v), 0) : undefined; },
  },
  { key: 'python-lock', matches: named('poetry.lock', 'uv.lock', 'pdm.lock'), ecosystem: 'pypi', reason: 'no PyPI packages were inventoried from this lockfile', count: countLines(/^\[\[package\]\]/) },
  {
    key: 'Pipfile.lock', matches: named('Pipfile.lock'), ecosystem: 'pypi', reason: 'no PyPI packages were inventoried from this lockfile',
    count: (c) => { const j = json(c) as { default?: unknown; develop?: unknown } | undefined; return j ? keysOf(j.default) + keysOf(j.develop) : undefined; },
  },
  {
    key: 'package-lock.json', matches: named('package-lock.json', 'npm-shrinkwrap.json'), ecosystem: 'npm', reason: 'no npm packages were inventoried from this lockfile',
    count: (c) => {
      const j = json(c) as { packages?: Record<string, unknown>; dependencies?: unknown } | undefined;
      if (!j) return undefined;
      return j.packages ? Object.keys(j.packages).filter((k) => k.includes('node_modules/')).length : keysOf(j.dependencies);
    },
  },
  { key: 'yarn.lock', matches: named('yarn.lock'), ecosystem: 'npm', reason: 'no npm packages were inventoried from this lockfile', count: countLines(/^"?[^\s#"_][^:]*"?:\s*$/) },
  { key: 'pnpm-lock.yaml', matches: named('pnpm-lock.yaml'), ecosystem: 'npm', reason: 'no npm packages were inventoried from this lockfile', count: (c) => (c === undefined ? undefined : section(c, 'packages:').filter((l) => /^ {2}\S.*:\s*$/.test(l)).length) },
  { key: 'bun.lock', matches: named('bun.lock'), ecosystem: 'npm', reason: 'no npm packages were inventoried from this lockfile', count: countLines(/^ {4}"[^"]+":\s*\[/) },

  // ---- Wave 6 C: manifests of reader-first ecosystems with no lockfile in their directory or above. Our readers read
  // lockfiles; without one the installed versions are unknown, so the declared dependencies are not inventoried.
  // (With cdxgen for that family, its unpinned components sit in the tree and suppress the gap, as before.)
  {
    key: 'package.json', matches: named('package.json'), ecosystem: 'npm', reason: 'no lockfile pins these npm dependencies, so they were not inventoried',
    accept: noLockAbove('package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb', 'deno.lock'),
    count: (c) => {
      const j = json(c) as Record<string, unknown> | undefined;
      if (!j) return undefined;
      const local = /^(link|file|workspace|portal):/;
      return ['dependencies', 'devDependencies', 'optionalDependencies'].reduce((n, k) => {
        const deps = j[k];
        return n + (deps && typeof deps === 'object' ? Object.values(deps).filter((v) => typeof v === 'string' && !local.test(v)).length : 0);
      }, 0);
    },
  },
  { key: 'Gemfile', matches: named('Gemfile'), ecosystem: 'rubygems', reason: 'no Gemfile.lock pins these gems, so they were not inventoried', accept: noLockAbove('Gemfile.lock'), count: countLines(/^\s*gem\s+['"]/) },
  {
    key: 'composer.json', matches: named('composer.json'), ecosystem: 'composer', reason: 'no composer.lock pins these Composer packages, so they were not inventoried',
    accept: noLockAbove('composer.lock'),
    count: (c) => {
      const j = json(c) as Record<string, unknown> | undefined;
      if (!j) return undefined;
      const platform = /^(php|hhvm|ext-|lib-|composer(-|$))/i;
      return ['require', 'require-dev'].reduce((n, k) => n + (j[k] && typeof j[k] === 'object' ? Object.keys(j[k] as object).filter((d) => d.includes('/') && !platform.test(d)).length : 0), 0);
    },
  },
  {
    key: 'Cargo.toml', matches: named('Cargo.toml'), ecosystem: 'cargo', reason: 'no Cargo.lock pins these crates, so they were not inventoried', accept: noLockAbove('Cargo.lock'),
    count: (c) => {
      if (c === undefined) return undefined;
      let n = 0;
      let deps = false;
      for (const l of lines(c)) {
        const h = /^\s*\[([^\]]+)\]\s*$/.exec(l);
        if (h) { deps = /(^|\.)(dev-|build-)?dependencies$/.test(h[1]!.trim()); continue; }
        if (deps && /^\s*[A-Za-z0-9_-]+\s*=/.test(l) && !/\bpath\s*=/.test(l) && !/\bworkspace\s*=\s*true/.test(l)) n++;
      }
      return n;
    },
  },
  {
    key: 'python-dist', matches: (p) => /\.(whl|egg)$/.test(base(p)),
    reason: 'committed Python wheels/eggs are not inventoried (their package and version are in the file name only)',
  },
  { key: 'mix.exs', matches: named('mix.exs'), ecosystem: 'hex', reason: 'no mix.lock pins these Hex packages, so they were not inventoried', accept: noLockAbove('mix.lock'), count: (c) => (c === undefined ? undefined : (c.match(/\{\s*:[a-z_0-9]+\s*,\s*"/g) ?? []).length) },
];

/** accept(): no lockfile of these names in the manifest's directory or any directory above it. */
function noLockAbove(...lockNames: string[]) {
  return (_c: string | undefined, p: string, files: ReadonlySet<string>) => {
    for (let d: string | undefined = dirOf(p); d !== undefined; d = d === '' ? undefined : dirOf(d)) {
      if (lockNames.some((n) => files.has(d ? `${d}/${n}` : n))) return false;
    }
    return true;
  };
}

function countRequires(c: string | undefined): number | undefined {
  if (c === undefined) return undefined;
  let n = 0;
  let block = false;
  for (const raw of lines(c)) {
    const l = raw.replace(/\/\/.*$/, '').trim();
    if (block) { if (l === ')') block = false; else if (l) n++; continue; }
    if (/^require\s*\($/.test(l)) block = true;
    else if (/^require\s+\S+\s+\S+/.test(l)) n++;
  }
  return n;
}

// ======================================================================================================================
// The catch-all. Every dependency manifest or lockfile another tool reads is either read by cvecatcher, carried
// by a rule above, handled by a dedicated reader, or named as an "unrecognised dependency file" gap below:
//   "<path>: <format> (<tool family>) is not inventoried by cvecatcher (<n> entries)".
//
// Sources (researched 2026-11-29; the file names were read from each tool's source at these versions):
//   - osv-scalibr v0.5.4 (249c1139e746): extractor/filesystem/language/** and misc/** FileRequired();
//   - syft v1.57.2 (1a72047fd46c): syft/pkg/cataloger/** WithParserByGlobs / FilesByGlob;
//   - cdxgen v13.9.0 (773e4040f62a): docs/PROJECT_TYPES.md checked against lib/cli/index.js globs;
//   - Renovate 45.4.0 (9bf2a5d8e49b): lib/modules/manager/*/index.ts defaultConfig.managerFilePatterns;
//   - GitHub docs "Dependency graph supported package ecosystems" (no version on the page; fetched 2026-11-29).
// DEPENDENCY_FILE_SAMPLES records one sample path per researched name (and which tools list it); NOT_DEPENDENCY_FILES
// records the names deliberately left out, with the reason. The guard test (census-catchall.test.ts) checks both.
//
// False-positive control: exact names only (never "*.lock" or "*.yaml"), a generic name needs its format's marker
// (Gleam manifest.toml, META.json, opam), an entry count of 0 is not a gap, a companion manifest is covered by its
// lockfile (`noLockAbove`) or by any component of its ecosystem in its tree (`ecosystem`), and catch-all findings in
// development trees are labelled "[development tree]".
// ======================================================================================================================

/** Which other tool lists the name (see the source versions above). */
export type ExtractorSource = 'scalibr' | 'syft' | 'cdxgen' | 'renovate' | 'github';

export interface DependencyFileSample {
  /** A repo-relative path with that name, e.g. "pyproject.toml" or ".github/workflows/ci.yml". */
  path: string;
  seenIn: readonly ExtractorSource[];
}

/** Named on purpose as not a dependency file for the census (the guard test checks that no rule matches them). */
export interface NotDependencyFile {
  path: string;
  seenIn: readonly ExtractorSource[];
  why: string;
}

const sample = (path: string, tools: string): DependencyFileSample => ({ path, seenIn: tools.split(' ') as ExtractorSource[] });
const notDep = (path: string, tools: string, why: string): NotDependencyFile => ({ path, seenIn: tools.split(' ') as ExtractorSource[], why });

/** Count of matches of a global regular expression. */
const countAll = (re: RegExp) => (c: string | undefined) => (c === undefined ? undefined : (c.match(re) ?? []).length);
const TOML_HEADER = /^\s*\[([^[\]]+)\]\s*(#.*)?$/;

/** `key = ...` lines in the TOML tables whose header satisfies `isTable` (keys in `skip` are not counted). */
function tomlKeys(c: string | undefined, isTable: (header: string) => boolean, skip: ReadonlySet<string> = new Set()): number | undefined {
  if (c === undefined) return undefined;
  let n = 0;
  let on = false;
  for (const l of lines(c)) {
    const h = TOML_HEADER.exec(l);
    if (h) { on = isTable(h[1]!.trim().replace(/["']/g, '')); continue; }
    if (/^\s*\[\[/.test(l)) { on = false; continue; }
    const k = /^\s*["']?([A-Za-z0-9_.@/-]+)["']?\s*=/.exec(l);
    if (on && k && !skip.has(k[1]!.toLowerCase())) n++;
  }
  return n;
}

/** pyproject.toml: PEP 621 dependencies and optional dependencies, PEP 735 groups, Poetry tables (not python itself). */
function pyprojectCount(c: string | undefined): number | undefined {
  if (c === undefined) return undefined;
  let n = tomlKeys(c, (h) => /^tool\.poetry\.(dev-)?dependencies$|^tool\.poetry\.group\.[^.]+\.dependencies$/.test(h), new Set(['python']))!;
  let table = '';
  let inArray = false;
  for (const l of lines(c)) {
    if (!inArray) {
      const h = TOML_HEADER.exec(l);
      if (h) { table = h[1]!.trim(); continue; }
    }
    let rest: string;
    if (inArray) rest = l;
    else {
      const m = /^\s*([A-Za-z0-9_.-]+)\s*=\s*\[(.*)$/.exec(l);
      const isDeps = m && ((table === 'project' && m[1] === 'dependencies') || table === 'project.optional-dependencies' || table === 'dependency-groups');
      if (!isDeps) continue;
      rest = m[2]!;
      inArray = true;
    }
    // Strings are entries; an inline table ({include-group = "x"}) is not; a comment or the closing bracket ends the scan.
    for (const t of rest.match(/\{[^}]*\}|"(?:[^"\\]|\\.)*"|'[^']*'|#|\]/g) ?? []) {
      if (t === '#') break;
      if (t === ']') { inArray = false; break; }
      if (!t.startsWith('{')) n++;
    }
  }
  return n;
}

/** setup.py: entries of a literal install_requires list; undefined when it is computed; 0 without install_requires. */
function setupPyCount(c: string | undefined): number | undefined {
  if (c === undefined) return undefined;
  const m = /install_requires\s*=\s*\[([^\]]*)\]/.exec(c);
  if (m) return (m[1]!.match(/"[^"]*"|'[^']*'/g) ?? []).length;
  return /install_requires/.test(c) ? undefined : 0;
}

/** setup.cfg: install_requires values (inline and continuation lines). */
function setupCfgCount(c: string | undefined): number | undefined {
  if (c === undefined) return undefined;
  let n = 0;
  let on = false;
  for (const l of lines(c)) {
    const m = /^install_requires\s*=\s*(.*)$/.exec(l);
    if (m) { on = true; if (m[1]!.trim() && !m[1]!.trim().startsWith('#')) n++; continue; }
    if (on && /^\s+\S/.test(l)) { if (!/^\s+#/.test(l)) n++; continue; }
    if (on && l.trim() !== '') on = false;
  }
  return n;
}

/** Items of a top-level YAML block list (`header:` followed by "- x" lines, indented or not). */
function yamlList(c: string | undefined, header: string, item: RegExp = /^\s*-\s+\S/): number | undefined {
  if (c === undefined) return undefined;
  let n = 0;
  let on = false;
  for (const l of lines(c)) {
    if (/^[^\s#-]/.test(l)) { on = l.trimEnd() === header; continue; }
    if (on && item.test(l)) n++;
  }
  return n;
}

/** Keys at two-space indent of top-level YAML mappings (pubspec, shard.yml); `sdk:` entries (Flutter SDK) skipped. */
function yamlKeys(c: string | undefined, headers: readonly string[]): number | undefined {
  if (c === undefined) return undefined;
  let n = 0;
  for (const h of headers) {
    const sec = section(c, h);
    sec.forEach((l, i) => { if (/^ {2}[^\s#][^:]*:/.test(l) && !/^ {4}sdk:/.test(sec[i + 1] ?? '')) n++; });
  }
  return n;
}

function jsonCount(f: (j: Record<string, unknown>) => number) {
  return (c: string | undefined): number | undefined => {
    const j = json(c);
    return j && typeof j === 'object' && !Array.isArray(j) ? f(j as Record<string, unknown>) : undefined;
  };
}
const arrLen = (v: unknown) => (Array.isArray(v) ? v.length : 0);
/** .NET deps.json / project.assets.json: libraries of type "package". */
const nugetLibraries = jsonCount((j) => Object.values((j['libraries'] ?? {}) as Record<string, { type?: unknown }>).filter((l) => l && l.type === 'package').length);

/** opam: entries of the depends: [...] field (constraints in braces are not entries). */
function opamDepends(c: string | undefined): number | undefined {
  if (c === undefined) return undefined;
  const m = /\bdepends\s*:\s*\[([\s\S]*?)\]/.exec(c);
  return m ? (m[1]!.replace(/\{[^}]*\}/g, '').match(/"[^"]+"/g) ?? []).length : 0;
}

/** LuaRocks rockspec: dependencies = { ... } strings except the Lua runtime. */
function rockspecDeps(c: string | undefined): number | undefined {
  if (c === undefined) return undefined;
  const m = /\bdependencies\s*=\s*\{([\s\S]*?)\}/.exec(c);
  return m ? (m[1]!.match(/"[^"]*"|'[^']*'/g) ?? []).filter((s) => !/^["']lua\b/.test(s)).length : 0;
}

/** Nimble: package strings of `requires` lines, except nim itself. */
const nimbleRequires = (c: string | undefined) =>
  c === undefined ? undefined : lines(c).filter((l) => /^\s*requires\b/.test(l)).flatMap((l) => l.match(/"[^"]*"/g) ?? []).filter((s) => !/^"nim\b/.test(s)).length;

/** SwiftPM pins (Package.resolved v1 and v2/v3). */
function resolvedPins(c: string | undefined): number | undefined {
  const j = json(c) as { pins?: unknown[]; object?: { pins?: unknown[] } } | undefined;
  return j ? (j.pins ?? j.object?.pins ?? []).length : undefined;
}

const sameDir = (p: string, name: string) => (dirOf(p) ? `${dirOf(p)}/${name}` : name);
/** accept(): no file of these names next to it (the sibling carries the gap). */
const noSibling = (...names: string[]) => (_c: string | undefined, p: string, files: ReadonlySet<string>) => !names.some((n) => files.has(sameDir(p, n)));
const has = (re: RegExp) => (c: string | undefined) => re.test(c ?? '');

interface CatchAllSpec {
  key: string;
  matches: (relPath: string) => boolean;
  format: string;
  family: string;
  ecosystem?: Ecosystem;
  count?: CensusRule['count'];
  accept?: CensusRule['accept'];
}

const GHA_WORKFLOW = /(^|\/)(workflow-templates|\.(github|gitea|forgejo)\/workflows)\/[^/]+\.ya?ml$/;
/** `uses:` references other than local actions (./ and ../). */
const actionUses = countLines(/^\s*(?:-\s+)?uses:\s*['"]?(?!\.{1,2}\/)[^\s'"#]/);

/** Unrecognised dependency files: formats other tools read that cvecatcher has no reader for. */
const CATCHALL_SPECS: readonly CatchAllSpec[] = [
  // ---- Python: companion manifests (covered by any PyPI component in their tree, i.e. a read lockfile or cdxgen)
  { key: 'pyproject.toml', matches: named('pyproject.toml'), format: 'pyproject.toml dependencies', family: 'PyPI', ecosystem: 'pypi', count: pyprojectCount },
  {
    key: 'Pipfile', matches: named('Pipfile'), format: 'Pipenv Pipfile', family: 'PyPI', ecosystem: 'pypi', accept: noLockAbove('Pipfile.lock'),
    count: (c) => tomlKeys(c, (h) => h === 'packages' || h === 'dev-packages'),
  },
  { key: 'setup.py', matches: named('setup.py'), format: 'setuptools setup.py', family: 'PyPI', ecosystem: 'pypi', count: setupPyCount },
  { key: 'setup.cfg', matches: named('setup.cfg'), format: 'setuptools setup.cfg', family: 'PyPI', ecosystem: 'pypi', count: setupCfgCount },
  {
    // scalibr/syft/Renovate read any *requirements*.txt; our PyPI reader only names starting with "requirements".
    key: 'requirements-other', matches: (p) => /.requirements[^/]*\.(txt|in)$/i.test(base(p)) && !ECOSYSTEM_INFO.pypi.manifests.test(p),
    format: 'pip requirements file with a non-standard name', family: 'PyPI', count: countLines(/^\s*[A-Za-z0-9][A-Za-z0-9._-]*\s*([<>=!~;[@]|$)/),
  },
  { key: 'py.lock', matches: (p) => /\.py\.lock$/.test(base(p)), format: 'PEP 723 script lockfile', family: 'PyPI', count: countLines(/^\[\[packages?\]\]/) },
  // ---- Conda / pixi
  { key: 'conda-env', matches: named('environment.yml', 'environment.yaml', 'env.yml', 'env.yaml'), format: 'Conda environment file', family: 'Conda', count: (c) => yamlList(c, 'dependencies:', /^\s*-\s+(?!pip:\s*$)\S/) },
  { key: 'conda-lock', matches: named('conda-lock.yml', 'conda-lock.yaml'), format: 'conda-lock lockfile', family: 'Conda', count: countLines(/^\s*-?\s*name:\s*\S/) },
  { key: 'pixi.lock', matches: named('pixi.lock'), format: 'pixi lockfile', family: 'Conda/PyPI (pixi)', count: countLines(/^\s*- (conda|pypi):/) },
  {
    key: 'pixi.toml', matches: named('pixi.toml', 'mojoproject.toml'), format: 'pixi manifest', family: 'Conda/PyPI (pixi)', accept: noLockAbove('pixi.lock'),
    count: (c) => tomlKeys(c, (h) => /(^|\.)(pypi-)?dependencies$/.test(h), new Set(['python'])),
  },
  // ---- JavaScript
  {
    key: 'deno.json', matches: named('deno.json', 'deno.jsonc'), format: 'Deno import map', family: 'Deno', accept: noLockAbove('deno.lock'),
    count: (c) => {
      const j = json(c) ?? json(c?.replace(/^\s*\/\/.*$/gm, '')) as { imports?: unknown } | undefined;
      return j ? keysOf((j as { imports?: unknown }).imports) : undefined;
    },
  },
  { key: 'bower.json', matches: named('bower.json'), format: 'Bower manifest', family: 'Bower', count: jsonCount((j) => keysOf(j['dependencies']) + keysOf(j['devDependencies'])) },
  // ---- JVM
  { key: 'gradle-verification', matches: (p) => /(^|\/)gradle\/verification-metadata\.xml$/.test(p), format: 'Gradle dependency verification metadata', family: 'Maven', ecosystem: 'maven', count: countAll(/<component\s/g) },
  { key: 'pom', matches: (p) => /.\.pom$|.\.pom\.xml$/.test(base(p)), format: 'Maven POM', family: 'Maven', ecosystem: 'maven', count: countAll(/<dependency>/g) },
  { key: 'mill', matches: named('build.mill', 'build.sc'), format: 'Mill build', family: 'Maven (Mill)', count: countAll(/\b(?:ivy|mvn)"[^"]+"/g) },
  { key: 'scala-cli', matches: named('project.scala'), format: 'scala-cli using directives', family: 'Maven (scala-cli)', count: countLines(/^\s*\/\/>\s*using\s+(test\.)?(deps?|libs?)\b/) },
  { key: 'kotlin-script', matches: (p) => /.\.main\.kts$/.test(base(p)), format: 'Kotlin script @file:DependsOn', family: 'Maven', count: countAll(/@file:DependsOn\(/g) },
  { key: 'bb.edn', matches: named('bb.edn'), format: 'babashka bb.edn', family: 'Clojure', count: countAll(/:mvn\/version|:git\/(?:sha|tag)/g) },
  { key: 'smithy-build', matches: named('smithy-build.json'), format: 'Smithy build Maven dependencies', family: 'Maven', count: jsonCount((j) => arrLen((j['maven'] as { dependencies?: unknown } | undefined)?.dependencies)) },
  // ---- Bazel
  { key: 'MODULE.bazel', matches: (p) => /(^|\.)MODULE\.bazel$/.test(base(p)), format: 'Bazel module', family: 'Bazel', count: countAll(/\bbazel_dep\s*\(/g) },
  { key: 'MODULE.bazel.lock', matches: named('MODULE.bazel.lock'), format: 'Bazel module lockfile without MODULE.bazel', family: 'Bazel', accept: noSibling('MODULE.bazel') },
  {
    key: 'WORKSPACE', matches: named('WORKSPACE', 'WORKSPACE.bazel', 'WORKSPACE.bzlmod'), format: 'Bazel WORKSPACE repositories', family: 'Bazel',
    count: countAll(/\b(?:http_archive|git_repository|new_git_repository|go_repository|maven_install|http_jar|http_file)\s*\(/g),
  },
  {
    key: 'maven_install.json', matches: named('maven_install.json'), format: 'rules_jvm_external lockfile', family: 'Maven (Bazel)',
    count: jsonCount((j) => keysOf(j['artifacts']) || arrLen((j['dependency_tree'] as { dependencies?: unknown } | undefined)?.dependencies)),
  },
  // ---- .NET
  { key: 'paket.lock', matches: named('paket.lock'), format: 'Paket lockfile', family: 'NuGet', count: countLines(/^ {4}\S+ \(/) },
  { key: 'paket.dependencies', matches: named('paket.dependencies'), format: 'Paket dependencies', family: 'NuGet', accept: noLockAbove('paket.lock'), count: countLines(/^\s*(nuget|github|git|http|gist|clitool)\s+\S/) },
  { key: 'nuspec', matches: (p) => /.\.nuspec$/.test(base(p)), format: 'NuGet .nuspec', family: 'NuGet', ecosystem: 'nuget', count: countAll(/<dependency\s/g) },
  { key: 'project.assets.json', matches: named('project.assets.json'), format: 'NuGet restore output (project.assets.json)', family: 'NuGet', ecosystem: 'nuget', count: nugetLibraries },
  { key: 'deps.json', matches: (p) => /.\.deps\.json$/.test(base(p)), format: '.NET deps.json', family: 'NuGet', ecosystem: 'nuget', count: nugetLibraries },
  {
    key: 'msbuild-props', matches: (p) => /^Directory\.Build\.(props|targets)$|.\.vcxproj$/.test(base(p)), format: 'MSBuild PackageReference', family: 'NuGet', ecosystem: 'nuget',
    count: countAll(/<PackageReference\b/gi),
  },
  { key: 'dotnet-tools.json', matches: named('dotnet-tools.json'), format: '.NET local tools manifest', family: 'NuGet', count: jsonCount((j) => keysOf(j['tools'])) },
  // ---- Go
  { key: 'go.sum', matches: named('go.sum'), format: 'go.sum without an inventoried go.mod', family: 'Go', ecosystem: 'go', count: (c) => (c === undefined ? undefined : lines(c).filter((l) => l.trim() && !/\/go\.mod h1:/.test(l)).length) },
  { key: 'Gopkg.lock', matches: named('Gopkg.lock'), format: 'dep lockfile', family: 'Go', count: countLines(/^\[\[projects\]\]/) },
  { key: 'Gopkg.toml', matches: named('Gopkg.toml'), format: 'dep manifest', family: 'Go', accept: noLockAbove('Gopkg.lock'), count: countLines(/^\[\[constraint\]\]/) },
  // ---- Ruby
  { key: 'gems.locked', matches: (p) => /^(gems\.locked|Gemfile\.[^/]+\.lock)$/.test(base(p)), format: 'Bundler lockfile (alternate name)', family: 'RubyGems', count: countLines(/^ {4}[^\s(]+ \(/) },
  { key: 'gems.rb', matches: named('gems.rb'), format: 'Bundler gems.rb', family: 'RubyGems', accept: noLockAbove('gems.locked', 'Gemfile.lock'), count: countLines(/^\s*gem\s+['"]/) },
  { key: 'gemspec', matches: (p) => /.\.gemspec$/.test(base(p)), format: 'gemspec', family: 'RubyGems', ecosystem: 'rubygems', count: countAll(/\.add_(?:runtime_|development_)?dependency\b/g) },
  // ---- Apple platforms
  { key: 'Podfile', matches: named('Podfile'), format: 'CocoaPods Podfile without Podfile.lock', family: 'CocoaPods', accept: noLockAbove('Podfile.lock'), count: countLines(/^\s*pod\s+['"]/) },
  { key: 'podspec', matches: (p) => /.\.podspec$/.test(base(p)), format: 'CocoaPods podspec', family: 'CocoaPods', count: countAll(/\.dependency\s+['"]/g) },
  { key: 'Cartfile', matches: named('Cartfile', 'Cartfile.private'), format: 'Carthage Cartfile without Cartfile.resolved', family: 'Carthage', accept: noLockAbove('Cartfile.resolved'), count: countLines(/^\s*(github|git|binary)\s/) },
  { key: '.package.resolved', matches: named('.package.resolved'), format: 'SwiftPM pins (.package.resolved)', family: 'SwiftPM', count: resolvedPins },
  {
    key: 'Package@swift', matches: (p) => /^Package@swift-[^/]+\.swift$/.test(base(p)), format: 'SwiftPM version-specific manifest', family: 'SwiftPM',
    accept: (c, p, files) => noSibling('Package.swift', 'Package.resolved')(c, p, files) && /\.package\s*\(/.test(c ?? ''),
  },
  { key: 'Mintfile', matches: named('Mintfile'), format: 'Mint Mintfile', family: 'Swift (Mint)', count: countLines(/^\s*[^#\s]+\/[^#\s]+/) },
  // ---- Dart
  { key: 'pubspec.yaml', matches: named('pubspec.yaml', 'pubspec.yml'), format: 'Pub manifest without pubspec.lock', family: 'Pub', accept: noLockAbove('pubspec.lock'), count: (c) => yamlKeys(c, ['dependencies:', 'dev_dependencies:']) },
  {
    key: 'package_config.json', matches: (p) => /(^|\/)\.dart_tool\/package_config\.json$/.test(p), format: 'Dart package_config.json', family: 'Pub', ecosystem: 'pub',
    count: jsonCount((j) => (Array.isArray(j['packages']) ? (j['packages'] as { rootUri?: unknown }[]).filter((x) => typeof x?.rootUri === 'string' && !x.rootUri.startsWith('../')).length : 0)),
  },
  // ---- Erlang / Gleam
  { key: 'rebar.lock', matches: named('rebar.lock'), format: 'rebar3 lockfile', family: 'Hex (Erlang)', count: countAll(/\{<<"[^"]+">>,\s*\{/g) },
  { key: 'rebar.config', matches: named('rebar.config'), format: 'rebar3 config without rebar.lock', family: 'Hex (Erlang)', accept: (c, p, f) => noLockAbove('rebar.lock')(c, p, f) && /\{\s*deps\s*,\s*\[\s*[^\]\s]/.test(c ?? '') },
  { key: 'gleam.toml', matches: named('gleam.toml'), format: 'Gleam manifest without manifest.toml', family: 'Hex (Gleam)', accept: noSibling('manifest.toml'), count: (c) => tomlKeys(c, (h) => h === 'dependencies' || h === 'dev-dependencies' || h === 'dev_dependencies') },
  { key: 'gleam-manifest', matches: named('manifest.toml'), format: 'Gleam manifest.toml', family: 'Hex (Gleam)', accept: has(/build_tools\s*=/), count: countAll(/\{\s*name\s*=\s*"/g) },
  // ---- Julia
  { key: 'Manifest.toml', matches: named('Manifest.toml', 'JuliaManifest.toml'), format: 'Julia manifest', family: 'Julia', count: countLines(/^\[\[(?:deps\.)?[^\]]+\]\]/) },
  { key: 'Project.toml', matches: named('Project.toml', 'JuliaProject.toml'), format: 'Julia project without Manifest.toml', family: 'Julia', accept: noLockAbove('Manifest.toml', 'JuliaManifest.toml'), count: (c) => tomlKeys(c, (h) => h === 'deps') },
  // ---- OCaml, Perl, Lua, Crystal, Nim, Elm, Zig
  { key: 'opam', matches: (p) => /^(opam|.+\.opam|.+\.opam\.locked)$/.test(base(p)), format: 'opam package file', family: 'opam', count: opamDepends },
  { key: 'cpanfile', matches: named('cpanfile'), format: 'cpanfile', family: 'CPAN', accept: noLockAbove('cpanfile.snapshot'), count: countLines(/^\s*(requires|recommends|suggests|test_requires|build_requires|configure_requires|author_requires)\s+['"]/) },
  { key: 'cpanfile.snapshot', matches: named('cpanfile.snapshot'), format: 'Carton snapshot', family: 'CPAN', count: (c) => (c === undefined ? undefined : section(c, 'DISTRIBUTIONS').filter((l) => /^ {2}\S/.test(l)).length) },
  { key: 'cpan-meta', matches: named('META.json', 'META.yml'), format: 'CPAN distribution metadata', family: 'CPAN', accept: has(/meta-spec|"prereqs"|^requires:/m) },
  { key: 'rockspec', matches: (p) => /.\.rockspec$/.test(base(p)), format: 'LuaRocks rockspec', family: 'LuaRocks', count: rockspecDeps },
  { key: 'luarocks.lock', matches: named('luarocks.lock'), format: 'LuaRocks lockfile', family: 'LuaRocks', count: countAll(/\["[^"]+"\]\s*=\s*"/g) },
  { key: 'shard.lock', matches: named('shard.lock'), format: 'Crystal shard.lock', family: 'Crystal shards', count: (c) => (c === undefined ? undefined : section(c, 'shards:').filter((l) => /^ {2}\S.*:\s*$/.test(l)).length) },
  { key: 'shard.yml', matches: named('shard.yml'), format: 'Crystal shard.yml without shard.lock', family: 'Crystal shards', accept: noLockAbove('shard.lock'), count: (c) => yamlKeys(c, ['dependencies:', 'development_dependencies:']) },
  { key: 'nimble.lock', matches: named('nimble.lock'), format: 'Nimble lockfile', family: 'Nimble', count: jsonCount((j) => keysOf(j['packages'])) },
  { key: 'nimble', matches: (p) => /.\.nimble$/.test(base(p)), format: 'Nimble package file without nimble.lock', family: 'Nimble', accept: noLockAbove('nimble.lock'), count: nimbleRequires },
  {
    key: 'elm.json', matches: (p) => /(^|\/)(elm\.json|elm-package\.json|elm-stuff\/exact-dependencies\.json)$/.test(p), format: 'Elm package file', family: 'Elm',
    count: jsonCount((j) => {
      if (!('dependencies' in j) && !('test-dependencies' in j)) return keysOf(j); // exact-dependencies.json: { name: version }
      const deps = (v: unknown): number => (v && typeof v === 'object' && ('direct' in v || 'indirect' in v) ? keysOf((v as Record<string, unknown>)['direct']) + keysOf((v as Record<string, unknown>)['indirect']) : keysOf(v));
      return deps(j['dependencies']) + deps(j['test-dependencies']);
    }),
  },
  { key: 'build.zig.zon', matches: named('build.zig.zon'), format: 'Zig package manifest', family: 'Zig', count: countAll(/\.url\s*=/g) },
  // ---- C/C++, Nix, Spack
  { key: 'collider.lock', matches: named('collider.lock', 'xmake-requires.lock'), format: 'C/C++ package lockfile', family: 'C/C++' },
  { key: 'spack.lock', matches: named('spack.lock'), format: 'Spack lockfile', family: 'Spack', count: jsonCount((j) => keysOf(j['concrete_specs'])) },
  { key: 'flake.nix', matches: named('flake.nix'), format: 'Nix flake without flake.lock', family: 'Nix', accept: (c, p, f) => noLockAbove('flake.lock')(c, p, f) && /\binputs\b/.test(c ?? '') },
  { key: 'devbox', matches: named('devbox.json', 'devbox.lock'), format: 'Devbox packages', family: 'Nix (Devbox)', count: jsonCount((j) => (Array.isArray(j['packages']) ? arrLen(j['packages']) : keysOf(j['packages']))) },
  { key: '.gitmodules', matches: named('.gitmodules'), format: 'git submodules', family: 'git', count: countLines(/^\s*\[submodule\s/) },
  // ---- Helm, Terraform, jsonnet, Puppet
  { key: 'Chart.lock', matches: named('Chart.lock'), format: 'Helm chart lockfile', family: 'Helm', count: (c) => yamlList(c, 'dependencies:', /^\s*-\s*name:/) },
  { key: 'Chart.yaml', matches: named('Chart.yaml', 'Chart.yml'), format: 'Helm chart dependencies', family: 'Helm', accept: noSibling('Chart.lock'), count: (c) => yamlList(c, 'dependencies:', /^\s*-\s*name:/) },
  { key: 'helmfile', matches: (p) => /(^|\/)(helmfile\.ya?ml(\.gotmpl)?|helmfile\.d\/[^/]+\.ya?ml(\.gotmpl)?)$/.test(p), format: 'helmfile releases', family: 'Helm', count: countLines(/^\s*(?:-\s+)?chart:\s*\S/) },
  { key: 'helmfile.lock', matches: named('helmfile.lock'), format: 'helmfile lockfile', family: 'Helm', count: (c) => yamlList(c, 'dependencies:', /^\s*-\s*name:/) },
  { key: 'terraform-lock', matches: named('.terraform.lock.hcl'), format: 'Terraform provider lockfile', family: 'Terraform', count: countLines(/^provider\s+"/) },
  { key: 'terragrunt', matches: named('terragrunt.hcl'), format: 'Terragrunt module source', family: 'Terraform', count: countLines(/^\s*source\s*=/) },
  { key: 'jsonnetfile', matches: named('jsonnetfile.json', 'jsonnetfile.lock.json'), format: 'jsonnet-bundler file', family: 'jsonnet', count: jsonCount((j) => arrLen(j['dependencies'])) },
  { key: 'Puppetfile', matches: named('Puppetfile'), format: 'Puppetfile', family: 'Puppet Forge', count: countLines(/^\s*mod\s+['"]/) },
  // ---- CI and container references
  { key: 'github-actions', matches: (p) => GHA_WORKFLOW.test(p) || /^action\.ya?ml$/.test(base(p)), format: 'GitHub Actions uses: references', family: 'GitHub Actions', count: actionUses },
  { key: 'actions.lock', matches: (p) => /(^|\/)\.github\/workflows\/actions\.lock$/.test(p), format: 'GitHub Actions lockfile', family: 'GitHub Actions' },
  { key: 'pre-commit', matches: named('.pre-commit-config.yaml', '.pre-commit-config.yml'), format: 'pre-commit hook repositories', family: 'pre-commit', count: countLines(/^\s*-\s*repo:\s*['"]?(?!local\b|meta\b)\S/) },
  { key: 'docker-compose', matches: (p) => /^(docker-)?compose[^/]*\.ya?ml$/.test(base(p)), format: 'Docker Compose service images', family: 'container images', count: countLines(/^\s+image:\s*['"]?[^\s'"#]/) },
];

/** Files a dedicated cvecatcher reader handles and names its own gaps for: never a census line, never the catch-all's. */
export const HANDLED_ELSEWHERE_RULES: readonly CensusRule[] = [
  {
    key: 'gradle-build', matches: (p) => /\.gradle(\.kts)?$/.test(base(p)) || /^(buildscript|settings)-gradle\.lockfile$/.test(base(p)),
    reason: 'read by the Gradle resolver', handledBy: 'gradle.ts (findGradleBuilds / applyGradleResolution)',
  },
  {
    key: 'sbt-build', matches: (p) => (/\.sbt$/.test(base(p)) && base(p) !== 'build.sbt') || /(^|\/)project\/([^/]+\.scala|build\.properties)$/.test(p) || base(p) === 'build.sbt.lock',
    reason: 'read by the sbt resolver', handledBy: 'sbt.ts (findSbtBuilds / applySbtResolution)',
  },
  { key: 'go-workspace', matches: named('go.work', 'go.work.sum'), reason: 'lists local modules whose go.mod files are read', handledBy: 'go inventory (each module\'s go.mod)' },
];

/** The catch-all rules, one per unrecognised format. */
export const CATCHALL_RULES: readonly CensusRule[] = CATCHALL_SPECS.map((s) => ({
  key: `unrecognised:${s.key}`, matches: s.matches, reason: `${s.format} (${s.family}) is not inventoried by cvecatcher`, catchAll: true,
  ...(s.ecosystem ? { ecosystem: s.ecosystem } : {}), ...(s.count ? { count: s.count } : {}), ...(s.accept ? { accept: s.accept } : {}),
}));

/** Every rule the census applies: dedicated rules, files handled elsewhere, then the catch-all. */
export const CENSUS_RULES: readonly CensusRule[] = [...KNOWN_RULES, ...HANDLED_ELSEWHERE_RULES, ...CATCHALL_RULES];

/**
 * One sample path per dependency file name the researched tools list (versions in the header of this section). The
 * guard test checks each is matched by exactly one census rule or read by an ECOSYSTEM_INFO pattern.
 */
export const DEPENDENCY_FILE_SAMPLES: readonly DependencyFileSample[] = [
  // npm / Deno / Bower
  sample('package.json', 'scalibr syft cdxgen renovate github'), sample('package-lock.json', 'scalibr syft cdxgen github'), sample('npm-shrinkwrap.json', 'scalibr cdxgen'),
  sample('yarn.lock', 'scalibr syft cdxgen github'), sample('pnpm-lock.yaml', 'scalibr syft cdxgen github'), sample('bun.lock', 'scalibr syft cdxgen renovate'),
  sample('bun.lockb', 'cdxgen renovate'), sample('deno.lock', 'syft cdxgen renovate github'), sample('deno.json', 'scalibr cdxgen renovate github'),
  sample('deno.jsonc', 'cdxgen renovate github'), sample('bower.json', 'cdxgen'),
  // Python / Conda / pixi
  sample('pyproject.toml', 'scalibr cdxgen renovate github'), sample('poetry.lock', 'scalibr syft cdxgen github'), sample('Pipfile.lock', 'scalibr syft cdxgen github'),
  sample('Pipfile', 'renovate github'), sample('pdm.lock', 'scalibr syft cdxgen'), sample('uv.lock', 'scalibr syft cdxgen'), sample('pylock.toml', 'scalibr cdxgen'),
  sample('pylock.dev.toml', 'scalibr cdxgen'), sample('requirements.txt', 'scalibr syft cdxgen renovate github'), sample('requirements/dev.txt', 'cdxgen'),
  sample('dev-requirements.txt', 'scalibr syft renovate'), sample('setup.py', 'scalibr syft cdxgen renovate github'), sample('setup.cfg', 'scalibr renovate'),
  sample('tool.py.lock', 'syft'), sample('environment.yml', 'cdxgen'), sample('environment.yaml', 'cdxgen'), sample('env.yml', 'cdxgen'), sample('env.yaml', 'cdxgen'),
  sample('conda-lock.yml', 'cdxgen'), sample('pixi.lock', 'cdxgen renovate'), sample('pixi.toml', 'renovate'), sample('mojoproject.toml', 'cdxgen'),
  // JVM
  sample('pom.xml', 'scalibr syft cdxgen renovate github'), sample('lib/x.pom', 'scalibr'), sample('x.pom.xml', 'renovate'), sample('gradle.lockfile', 'scalibr syft cdxgen renovate'),
  sample('buildscript-gradle.lockfile', 'scalibr syft'), sample('gradle/verification-metadata.xml', 'scalibr cdxgen'), sample('gradle/libs.versions.toml', 'scalibr cdxgen renovate'),
  sample('build.gradle', 'cdxgen renovate'), sample('build.gradle.kts', 'cdxgen renovate'), sample('settings.gradle', 'cdxgen renovate'),
  sample('build.sbt', 'cdxgen renovate'), sample('project/plugins.sbt', 'cdxgen renovate'), sample('project/Build.scala', 'cdxgen renovate'),
  sample('project/build.properties', 'cdxgen renovate'), sample('build.sbt.lock', 'cdxgen'), sample('build.mill', 'cdxgen'), sample('build.sc', 'cdxgen'),
  sample('project.scala', 'cdxgen'), sample('deps.main.kts', 'renovate'), sample('deps.edn', 'cdxgen renovate'), sample('bb.edn', 'renovate'),
  sample('project.clj', 'scalibr cdxgen renovate'), sample('smithy-build.json', 'renovate'),
  // Bazel
  sample('MODULE.bazel', 'scalibr cdxgen renovate github'), sample('tools.MODULE.bazel', 'renovate github'), sample('MODULE.bazel.lock', 'cdxgen github'),
  sample('WORKSPACE', 'scalibr cdxgen renovate github'), sample('WORKSPACE.bazel', 'scalibr cdxgen renovate'), sample('WORKSPACE.bzlmod', 'renovate'),
  sample('maven_install.json', 'github'),
  // .NET
  sample('App.csproj', 'scalibr cdxgen renovate github'), sample('App.fsproj', 'scalibr cdxgen renovate github'), sample('App.vbproj', 'scalibr cdxgen renovate github'),
  sample('Native.vcxproj', 'github'), sample('packages.config', 'scalibr cdxgen github'), sample('packages.lock.json', 'scalibr syft cdxgen renovate'),
  sample('obj/project.assets.json', 'scalibr cdxgen'), sample('Directory.Packages.props', 'scalibr cdxgen renovate'), sample('Directory.Build.props', 'scalibr cdxgen renovate'),
  sample('Directory.Build.targets', 'renovate'), sample('paket.dependencies', 'scalibr renovate'), sample('paket.lock', 'scalibr cdxgen'),
  sample('bin/App.deps.json', 'scalibr syft'), sample('Pkg.nuspec', 'github'), sample('.config/dotnet-tools.json', 'renovate'),
  // Go
  sample('go.mod', 'scalibr syft cdxgen renovate github'), sample('go.sum', 'syft cdxgen renovate'), sample('go.work', 'scalibr renovate'), sample('go.work.sum', 'renovate'),
  sample('Gopkg.lock', 'cdxgen'), sample('Gopkg.toml', 'cdxgen'),
  // Rust, PHP
  sample('Cargo.lock', 'scalibr syft cdxgen renovate github'), sample('Cargo.toml', 'scalibr cdxgen renovate github'),
  sample('composer.lock', 'scalibr syft cdxgen renovate github'), sample('composer.json', 'cdxgen renovate github'),
  // Ruby
  sample('Gemfile', 'cdxgen renovate github'), sample('Gemfile.lock', 'scalibr syft cdxgen renovate github'), sample('gems.locked', 'scalibr'),
  sample('Gemfile.next.lock', 'syft cdxgen'), sample('gems.rb', 'renovate'), sample('app.gemspec', 'scalibr syft cdxgen renovate github'),
  // Apple platforms
  sample('Podfile', 'cdxgen renovate'), sample('Podfile.lock', 'scalibr syft cdxgen renovate'), sample('Lib.podspec', 'cdxgen'), sample('Package.swift', 'cdxgen renovate'),
  sample('Package.resolved', 'scalibr syft cdxgen renovate github'), sample('.package.resolved', 'syft'), sample('Package@swift-5.9.swift', 'cdxgen'),
  sample('Cartfile', 'cdxgen'), sample('Cartfile.resolved', 'cdxgen'), sample('Mintfile', 'renovate'),
  // Dart
  sample('pubspec.lock', 'scalibr syft cdxgen renovate github'), sample('pubspec.yaml', 'syft cdxgen renovate github'), sample('pubspec.yml', 'syft renovate'),
  sample('.dart_tool/package_config.json', 'scalibr'),
  // Elixir / Erlang / Gleam
  sample('mix.exs', 'renovate'), sample('mix.lock', 'scalibr syft cdxgen renovate'), sample('rebar.lock', 'scalibr syft cdxgen'), sample('rebar.config', 'cdxgen'),
  sample('gleam.toml', 'scalibr cdxgen renovate'), sample('gleam/manifest.toml', 'cdxgen renovate'),
  // Haskell, R, Julia
  sample('stack.yaml', 'syft cdxgen'), sample('stack.yaml.lock', 'scalibr syft cdxgen'), sample('cabal.project.freeze', 'scalibr syft cdxgen'), sample('pkg.cabal', 'renovate'),
  sample('renv.lock', 'scalibr cdxgen'), sample('DESCRIPTION', 'scalibr syft'), sample('packrat/packrat.lock', 'cdxgen'),
  sample('Project.toml', 'scalibr cdxgen renovate github'), sample('JuliaProject.toml', 'renovate'), sample('Manifest.toml', 'scalibr cdxgen github'),
  // OCaml, Perl, Lua, Crystal, Nim, Elm, Zig
  sample('pkg.opam', 'syft cdxgen'), sample('opam', 'syft'), sample('pkg.opam.locked', 'cdxgen'), sample('cpanfile', 'cdxgen renovate'), sample('cpanfile.snapshot', 'cdxgen'),
  sample('META.json', 'syft'), sample('META.yml', 'syft'), sample('pkg-1.0-1.rockspec', 'syft cdxgen'), sample('luarocks.lock', 'cdxgen'),
  sample('shard.yml', 'cdxgen'), sample('shard.lock', 'cdxgen'), sample('pkg.nimble', 'cdxgen'), sample('nimble.lock', 'cdxgen'),
  sample('elm.json', 'cdxgen'), sample('elm-package.json', 'cdxgen'), sample('elm-stuff/exact-dependencies.json', 'cdxgen'), sample('build.zig.zon', 'scalibr cdxgen'),
  // C/C++, Nix, Spack, git
  sample('conanfile.txt', 'syft cdxgen renovate'), sample('conanfile.py', 'cdxgen renovate'), sample('conan.lock', 'scalibr syft cdxgen'), sample('vcpkg.json', 'syft cdxgen'),
  sample('collider.lock', 'cdxgen'), sample('xmake-requires.lock', 'cdxgen'), sample('spack.lock', 'cdxgen'), sample('flake.nix', 'cdxgen renovate'), sample('flake.lock', 'cdxgen'),
  sample('devbox.json', 'renovate'), sample('devbox.lock', 'renovate'), sample('.gitmodules', 'renovate'),
  // Helm, Terraform, jsonnet, Puppet
  sample('chart/Chart.yaml', 'cdxgen renovate'), sample('chart/Chart.lock', 'renovate'), sample('helmfile.yaml', 'renovate'), sample('helmfile.d/a.yaml', 'renovate'),
  sample('helmfile.lock', 'renovate'), sample('.terraform.lock.hcl', 'syft cdxgen renovate github'), sample('terragrunt.hcl', 'renovate'),
  sample('jsonnetfile.json', 'renovate'), sample('jsonnetfile.lock.json', 'renovate'), sample('Puppetfile', 'renovate'),
  // Containers, CI
  sample('Dockerfile', 'cdxgen renovate'), sample('Containerfile', 'cdxgen renovate'), sample('web.Dockerfile', 'cdxgen renovate'),
  sample('docker-compose.yml', 'cdxgen renovate'), sample('compose.yaml', 'renovate'), sample('docker-compose.prod.yaml', 'cdxgen renovate'),
  sample('.github/workflows/ci.yml', 'scalibr syft cdxgen renovate github'), sample('.github/workflows/release.yaml', 'scalibr syft cdxgen renovate github'),
  sample('.github/actions/setup/action.yml', 'syft renovate'), sample('action.yaml', 'renovate'), sample('workflow-templates/ci.yml', 'renovate'),
  sample('.gitea/workflows/ci.yml', 'renovate'), sample('.github/workflows/actions.lock', 'cdxgen renovate'), sample('.pre-commit-config.yaml', 'renovate'),
];

/** Names the researched tools list that the census deliberately does not treat as dependency files. */
export const NOT_DEPENDENCY_FILES: readonly NotDependencyFile[] = [
  ...['.nvmrc', '.node-version', '.bun-version', '.python-version', '.ruby-version', '.tool-versions', 'mise.toml', '.config/mise/config.toml', 'rust-toolchain.toml',
    'rust-toolchain', 'global.json', '.bazelversion', '.terraform-version', '.terragrunt-version', '.fvmrc', 'runtime.txt', '.prototools',
    'gradle/wrapper/gradle-wrapper.properties', '.mvn/wrapper/maven-wrapper.properties', 'mvnw']
    .map((p) => notDep(p, 'scalibr renovate', 'runtime or build-tool version pin, not a package dependency list')),
  ...['.gitlab-ci.yml', '.circleci/config.yml', 'azure-pipelines.yml', 'bitbucket-pipelines.yml', '.drone.yml', '.travis.yml', 'cloudbuild.yaml', 'bitrise.yml', 'buildkite.yml']
    .map((p) => notDep(p, 'renovate cdxgen', 'CI configuration (CI images and tool pins); container image references are the image-refs work package, not the census')),
  ...['values.yaml', 'kustomization.yaml', 'k8s/deployment.yaml', 'skaffold.yaml', 'main.tf', 'main.tofu', 'main.bicep', 'vendir.yml', 'fleet.yaml', 'requirements.yaml', 'requirements.yml', 'galaxy.yml']
    .map((p) => notDep(p, 'renovate cdxgen', 'IaC or ambiguous YAML name (Helm values, Kubernetes, Terraform modules, Helm v2 vs Ansible requirements.yml): too generic to name without parsing; images belong to image-refs')),
  ...['CMakeLists.txt', 'x.cmake', 'CMakePresets.json', 'meson.build', 'compile_commands.json', 'conaninfo.txt']
    .map((p) => notDep(p, 'cdxgen syft', 'C/C++ build script or build output: no declared dependency list to count (Conan and vcpkg manifests are census rules)')),
  ...['App.sln', 'build.cake', 'Plc.tsproj', 'settings.xml', '.mvn/extensions.xml', 'build.xml', 'gradle.properties', 'buildSrc/src/main/kotlin/x.kt', 'versions.props', 'x.bzl', '.yarnrc.yml', 'pnpm-workspace.yaml', 'rush.json', 'package.js', 'plugins.txt', 'project.yml', 'project.toml', 'manifest.json']
    .map((p) => notDep(p, 'renovate cdxgen', 'build configuration or a too-generic name; the dependencies it can carry are read from the lockfile or build files next to it')),
  ...['vendor/modules.txt', 'node_modules/.package-lock.json', 'vendor/composer/installed.json', 'envs/x/conda-meta/x.json', 'lib/x.dist-info/METADATA', 'x.egg-info/PKG-INFO', 'ebin/x.app']
    .map((p) => notDep(p, 'scalibr syft cdxgen', 'installed tree or build output (skipped dirs, vendored code is the vendored-library scan)')),
  ...['bom.json', 'x.cdx.json', 'x.spdx.json', 'notebook.ipynb', 'mod.ts', 'Formula/x.rb', 'pack.pl', 'x.typ', 'index.html']
    .map((p) => notDep(p, 'scalibr syft renovate', 'SBOM, source file, notebook or formula: not a dependency manifest the census can name by file name')),
];

export interface CensusFinding {
  rule: string;
  relPath: string;
  /** Dependency entries counted in the file, when known. */
  entries?: number;
  /** A catch-all finding inside a development tree (tools/, test/, docs/, fixtures/, ...); labelled in the gap. */
  devTree?: boolean;
}

export interface CensusOptions {
  root: string;
  rules?: readonly CensusRule[];
  skipDirs?: ReadonlySet<string>;
  excluded?: (relPath: string) => boolean;
  /** Files already reported in a gap (e.g. a parse failure in reconcile): not reported twice. */
  alreadyReported?: ReadonlySet<string>;
  maxFileBytes?: number;
  /** More files than this per rule are summarised in one gap line. */
  maxListed?: number;
  /** Called (in walk order) for each manifest not reported because a read requirements/lock file installs its directory. */
  onCovered?(coverage: CensusCoverage): void;
}

/** Repo-relative paths of every file matching a census rule, sorted (same walk as reconcile's findManifests). */
async function walk(o: CensusOptions, rules: readonly CensusRule[]): Promise<{ files: { relPath: string; rule: CensusRule }[]; all: Set<string> }> {
  const skip = o.skipDirs ?? DEFAULT_SKIP_DIRS;
  const files: { relPath: string; rule: CensusRule }[] = [];
  const all = new Set<string>();
  const visit = async (dir: string): Promise<void> => {
    let entries;
    try { entries = await readdir(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const full = join(dir, e.name);
      const rel = relative(o.root, full).split(sep).join('/');
      if (o.excluded?.(rel)) continue;
      if (e.isDirectory()) {
        if (!skip.has(e.name) && !e.name.startsWith('.cvecatcher')) await visit(full);
      } else if (e.isFile()) {
        all.add(rel);
        const rule = rules.find((r) => r.matches(rel));
        if (rule) files.push({ relPath: rel, rule });
      }
    }
  };
  await visit(o.root);
  return { files, all };
}

// ---- WP-84: a directory installed as a local path project (`-e ./dir`, `./dir`, `file:./dir`, `name @ file:./dir`,
// pip-tools `-e file:dir`, uv/Pipenv/Poetry/PDM directory sources) by a requirements or lock file that was read is part
// of that file's locked environment: its project manifest (pyproject.toml, setup.py, setup.cfg) is covered by the file,
// not a "manifest without a lock" gap. Paths are resolved against the checkout's file list only, never the disk, and a
// path leaving the checkout (absolute, `~`, a drive letter, `../` above the root, `file://`) is ignored.

/** A manifest the census does not report because a read requirements/lock file installs its directory. */
export interface CensusCoverage {
  rule: string;
  /** The covered manifest, e.g. "superset-core/pyproject.toml". */
  relPath: string;
  /** The read requirements/lock files that install its directory, sorted. */
  coveredBy: string[];
  /** One line naming the covering files, for logs and reports. */
  note: string;
}

/** Census rules whose manifest is the project metadata of its directory, covered by a local path install of it. */
export const LOCAL_PATH_COVERABLE_RULES: ReadonlySet<string> = new Set(['unrecognised:pyproject.toml', 'unrecognised:setup.py', 'unrecognised:setup.cfg']);
const PY_PROJECT_FILES = ['pyproject.toml', 'setup.py', 'setup.cfg'];
const PY_LOCKS = new Set(['uv.lock', 'Pipfile.lock', 'poetry.lock', 'pdm.lock']);

/**
 * The local path a requirements line installs, as written (forward slashes, no extras/markers/fragment), or undefined
 * for a package name, a VCS or remote URL, an option, or an absolute path. A bare line counts only when it starts with
 * `./`, `../` or `.` (pip treats anything else as a requirement name).
 */
export function requirementLocalPath(line: string): string | undefined {
  let l = line.replace(/(^|\s)#.*$/, '').trim();
  if (!l) return undefined;
  let explicit = false;
  const e = /^(?:-e|--editable)(?:\s*=\s*|\s+)(\S.*)$/.exec(l);
  if (e) { explicit = true; l = e[1]!.trim(); } else if (l.startsWith('-')) return undefined;
  const direct = /^[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:\[[^\]]*\])?\s*@\s*(\S.*)$/.exec(l);
  if (direct) { explicit = false; l = direct[1]!.trim(); }
  l = l.replace(/\s+(;|--).*$/, '').replace(/;.*$/, '').trim(); // environment markers, per-requirement options
  const url = /^file:(.*)$/i.exec(l);
  if (url) {
    l = url[1]!;
    if (l.startsWith('//')) return undefined; // file:///abs or file://host/...: outside the checkout
    try { l = decodeURIComponent(l); } catch { /* keep as written */ }
    explicit = true;
  } else if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(l) || /^[A-Za-z]+\+[A-Za-z]/.test(l)) {
    return undefined; // https://..., git+https://..., hg+ssh://...
  }
  l = l.replace(/#.*$/, '').replace(/\[[^\]]*\]$/, '').replace(/\\/g, '/').trim(); // #egg= fragment, [extras], Windows separators
  if (!l) return undefined;
  if (l.startsWith('/') || l.startsWith('~') || /^[A-Za-z]:(\/|$)/.test(l)) return undefined;
  if (!explicit && !/^\.{1,2}(\/|$)/.test(l)) return undefined;
  return l;
}

/** Local path sources of a uv/Pipenv/Poetry/PDM lockfile, as written. */
function lockLocalPaths(name: string, c: string): string[] {
  const out: string[] = [];
  const all = (re: RegExp) => { for (const m of c.matchAll(re)) out.push(m[1]!.replace(/\\\\/g, '/').replace(/\\/g, '/')); };
  if (name === 'uv.lock') all(/\b(?:editable|directory)\s*=\s*"([^"]+)"/g);
  else if (name === 'Pipfile.lock') all(/"path"\s*:\s*"([^"]+)"/g);
  else if (name === 'pdm.lock') all(/^\s*path\s*=\s*"([^"]+)"/gm);
  else if (name === 'poetry.lock') {
    for (const block of c.split(/^\[/m)) {
      if (!block.startsWith('package.source]') || !/^\s*type\s*=\s*"directory"/m.test(block)) continue;
      const u = /^\s*url\s*=\s*"([^"]+)"/m.exec(block);
      if (u) out.push(u[1]!.replace(/\\\\/g, '/').replace(/\\/g, '/'));
    }
  }
  return out.filter((p) => !(p.startsWith('/') || p.startsWith('~') || /^[A-Za-z]:(\/|$)/.test(p) || /^[A-Za-z][A-Za-z0-9+.-]*:/.test(p)));
}

/** `target` joined to `fromDir`, normalised; undefined when it leaves the checkout. "" is the root. */
function insideCheckout(fromDir: string, target: string): string | undefined {
  const n = posix.normalize(fromDir ? `${fromDir}/${target}` : target).replace(/\/+$/, '');
  if (n === '..' || n.startsWith('../') || n.startsWith('/')) return undefined;
  return n === '.' ? '' : n;
}

/**
 * Directories installed as local path projects by the given read requirements/lock files: directory -> covering files.
 * A relative path is tried against the file's own directory, then the checkout root (pip resolves against the working
 * directory and pip-compile is usually run from the root); the first that holds a Python project file wins.
 */
export async function localPathInstalls(root: string, files: readonly string[], all: ReadonlySet<string>, maxBytes = 20 * 1024 * 1024): Promise<Map<string, string[]>> {
  const isProject = (d: string) => PY_PROJECT_FILES.some((n) => all.has(d ? `${d}/${n}` : n));
  const out = new Map<string, Set<string>>();
  for (const f of [...files].sort()) {
    let c: string;
    try {
      const full = join(root, f);
      if ((await stat(full)).size > maxBytes) continue;
      c = await readFile(full, 'utf8');
    } catch { continue; }
    const targets = PY_LOCKS.has(base(f)) ? lockLocalPaths(base(f), c) : lines(c).map(requirementLocalPath).filter((t): t is string => t !== undefined);
    for (const t of targets) {
      const candidates = [insideCheckout(dirOf(f), t), insideCheckout('', t)].filter((d): d is string => d !== undefined);
      const d = candidates.find(isProject);
      if (d !== undefined) out.set(d, (out.get(d) ?? new Set()).add(f));
    }
  }
  return new Map([...out].map(([d, s]) => [d, [...s].sort()]));
}

/** Manifests in the checkout that no SBOM component came from. */
export async function manifestCensus(sbom: Sbom, o: CensusOptions): Promise<CensusFinding[]> {
  const rules = o.rules ?? CENSUS_RULES;
  const maxBytes = o.maxFileBytes ?? 20 * 1024 * 1024;
  const { files, all } = await walk(o, rules);
  const byPath = new Set<string>();
  const dirsByEco = new Map<Ecosystem, string[]>();
  for (const c of sbom.components) {
    const mp = c.location.manifestPath;
    if (!mp || mp.startsWith('/')) continue;
    byPath.add(mp);
    // A vendored library copy (static/js/jquery.min.js) is not a lockfile: it covers no npm manifest above it.
    if (c.ecosystem && !/\.m?js$/i.test(mp)) dirsByEco.set(c.ecosystem, [...(dirsByEco.get(c.ecosystem) ?? []), dirOf(mp)]);
  }
  const out: CensusFinding[] = [];
  let installs: Map<string, string[]> | undefined;
  for (const { relPath, rule } of files) {
    if (rule.handledBy || o.alreadyReported?.has(relPath) || byPath.has(relPath)) continue;
    if (rule.ecosystem) {
      const d = dirOf(relPath);
      const dirs = dirsByEco.get(rule.ecosystem) ?? [];
      if (dirs.some((x) => d === '' || x === d || x.startsWith(`${d}/`))) continue;
    }
    let content: string | undefined;
    if (rule.count || rule.accept) {
      try {
        const full = join(o.root, relPath);
        if ((await stat(full)).size <= maxBytes) content = await readFile(full, 'utf8');
      } catch { content = undefined; }
    }
    if (rule.accept && !rule.accept(content, relPath, all)) continue;
    const entries = rule.count?.(content, relPath);
    if (entries === 0) continue;
    if (LOCAL_PATH_COVERABLE_RULES.has(rule.key)) {
      // Read = a PyPI component came from the file (requirements) or from its directory (lockfiles attribute to the sibling manifest).
      const pyDirs = new Set(dirsByEco.get('pypi') ?? []);
      installs ??= await localPathInstalls(o.root, [...all].filter((f) => ECOSYSTEM_INFO.pypi.manifests.test(f) && !o.excluded?.(f)
        && (byPath.has(f) || (PY_LOCKS.has(base(f)) && pyDirs.has(dirOf(f))))), all, maxBytes);
      const by = installs.get(dirOf(relPath));
      if (by) {
        o.onCovered?.({ rule: rule.key, relPath, coveredBy: by, note: `${relPath}: covered by ${by.join(', ')}, which install${by.length === 1 ? 's' : ''} ${dirOf(relPath) || '.'}/ as a local path project; its dependencies are pinned there` });
        continue;
      }
    }
    out.push({ rule: rule.key, relPath, ...(entries !== undefined ? { entries } : {}), ...(rule.catchAll && isDevTreePath(relPath) ? { devTree: true } : {}) });
  }
  return out;
}

/** One gap line per rule (files listed, or summarised beyond `maxListed`), sorted. */
export function censusGaps(findings: readonly CensusFinding[], rules: readonly CensusRule[] = CENSUS_RULES, maxListed = 3): string[] {
  const byRule = new Map<string, CensusFinding[]>();
  // Catch-all findings in development trees get their own, labelled line.
  const group = (f: CensusFinding) => (f.devTree ? `${f.rule}\u0000dev` : f.rule);
  for (const f of findings) byRule.set(group(f), [...(byRule.get(group(f)) ?? []), f]);
  const gaps: string[] = [];
  for (const [groupKey, fs] of byRule) {
    const dev = groupKey.endsWith('\u0000dev');
    const key = dev ? groupKey.slice(0, -'\u0000dev'.length) : groupKey;
    const rule = rules.find((r) => r.key === key)!;
    const paths = fs.map((f) => f.relPath).sort();
    const counted = fs.filter((f) => f.entries !== undefined);
    const total = counted.reduce((n, f) => n + f.entries!, 0);
    const entries = counted.length ? ` (${total} ${total === 1 ? 'entry' : 'entries'}${counted.length < fs.length ? ' counted' : ''})` : '';
    const where = paths.length === 1
      ? paths[0]!
      : `${paths.length} files: ${paths.slice(0, maxListed).join(', ')}${paths.length > maxListed ? ', ...' : ''}`;
    gaps.push(`${where}: ${rule.reason}${entries}${dev ? ' [development tree]' : ''}`);
  }
  return gaps.sort();
}
