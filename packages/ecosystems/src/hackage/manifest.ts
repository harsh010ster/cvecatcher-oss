/**
 * Haskell manifest parsing for reconcile and Fix: `*.cabal`, `cabal.project.freeze` (and Stackage
 * `cabal.config`, which has the same format) and `stack.yaml.lock`.
 * Pure: output depends only on the inputs and is sorted (name, then version, then scope).
 */
import type { ManifestDeclaration } from '@cvecatcher/contracts';
import { parse as parseYaml } from 'yaml';
import { assertYamlDepth } from '../npm/yaml-guard.js';

export class HackageManifestError extends Error {
  constructor(readonly manifestPath: string, message: string) {
    super(`hackage: ${manifestPath}: ${message}`);
    this.name = 'HackageManifestError';
  }
}

/** A Hackage package name: alphanumeric words joined by single hyphens, each word containing a letter. */
const PKG_NAME_RE = /^[A-Za-z0-9]*[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]*[A-Za-z][A-Za-z0-9]*)*$/;
export const isHackagePackageName = (name: string): boolean => PKG_NAME_RE.test(name);
const VERSION_RE = /^(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*))*$/;

const cmpStr = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
type Scope = NonNullable<ManifestDeclaration['scope']>;
const SCOPE_RANK: Record<Scope, number> = { runtime: 0, build: 1, development: 2, optional: 3 };

function sortDecls(out: ManifestDeclaration[]): ManifestDeclaration[] {
  return out.sort((a, b) => cmpStr(a.name, b.name) || cmpStr(a.resolved ?? '', b.resolved ?? '') || cmpStr(a.scope ?? '', b.scope ?? ''));
}

// ---------------------------------------------------------------- Cabal field syntax (shared by .cabal and freeze files)
interface Line { indent: number; text: string }

/** Non-blank, non-comment lines with their indentation. Cabal comments are whole lines starting with "--". */
function cabalLines(content: string): Line[] {
  const out: Line[] = [];
  for (const raw of content.replace(/\r\n?/g, '\n').split('\n')) {
    const expanded = raw.replace(/\t/g, '        ');
    const text = expanded.trim();
    if (text === '' || text.startsWith('--')) continue;
    out.push({ indent: expanded.length - expanded.trimStart().length, text });
  }
  return out;
}

const FIELD_RE = /^([A-Za-z][A-Za-z0-9_-]*)\s*:(.*)$/;

/** Splits on commas outside `{ }` (sub-library sets `foo:{a,b}` and version sets `== { 1.2, 1.3 }`). */
function splitTopLevelCommas(s: string): string[] {
  const out: string[] = [];
  let depth = 0, cur = '';
  for (const c of s) {
    if (c === '{') depth++;
    else if (c === '}') depth = Math.max(0, depth - 1);
    if (c === ',' && depth === 0) { out.push(cur); cur = ''; continue; }
    cur += c;
  }
  out.push(cur);
  return out.map((x) => x.trim()).filter((x) => x !== '');
}

/** Normalises whitespace in a version range as written ("< 5" stays readable, "  " collapses). */
const normRange = (r: string) => r.replace(/\s+/g, ' ').trim();

// ---------------------------------------------------------------- cabal.project.freeze / cabal.config
export interface FreezeEntry {
  name: string;
  version: string;
  /** Qualifier as written: "any", "setup", "<pkg>:setup", ... ("" when unqualified). */
  qualifier: string;
}

/**
 * Exact pins (`[qualifier.]name ==X`) from every top-level `constraints:` field. Other entries carry no version and
 * are skipped: flag settings (`any.pandoc +embed_data_files`), `installed` (Stackage's GHC boot packages: their
 * versions come from the compiler, not this file), `source`, and non-exact ranges.
 */
export function readFreeze(manifestPath: string, content: string): FreezeEntry[] {
  const lines = cabalLines(content);
  const out: FreezeEntry[] = [];
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i]!;
    const m = FIELD_RE.exec(l.text);
    if (!m || l.indent !== 0 || m[1]!.toLowerCase() !== 'constraints') continue;
    let value = m[2]!;
    while (i + 1 < lines.length && lines[i + 1]!.indent > 0) value += `\n${lines[++i]!.text}`;
    for (const entry of splitTopLevelCommas(value)) {
      const em = /^(\S+)\s+(.*)$/s.exec(entry);
      if (!em) continue;
      const word = em[1]!, rest = em[2]!.trim();
      const dot = word.lastIndexOf('.');
      const name = dot < 0 ? word : word.slice(dot + 1);
      const qualifier = dot < 0 ? '' : word.slice(0, dot);
      if (!isHackagePackageName(name)) continue;
      const exact = /^==\s*(\S+)$/.exec(rest);
      if (!exact) continue;
      if (!VERSION_RE.test(exact[1]!)) throw new HackageManifestError(manifestPath, `invalid version for ${name}: ${JSON.stringify(exact[1])}`);
      out.push({ name, version: exact[1]!, qualifier });
    }
  }
  return out;
}

const isSetupQualifier = (q: string) => q === 'setup' || q.endsWith(':setup');

/**
 * cabal.project.freeze: one declaration per exact pin, `constraint` `==X`, `resolved` X. A freeze carries no graph, so
 * `direct` is false (reconcile derives directness from the local `.cabal` files). Pins qualified `setup.` /
 * `<pkg>:setup.` are custom-setup dependencies and get scope `build`; a package pinned at the same version both ways
 * is reported once, unscoped.
 */
export function parseCabalFreeze(manifestPath: string, content: string): ManifestDeclaration[] {
  const byKey = new Map<string, ManifestDeclaration>();
  for (const e of readFreeze(manifestPath, content)) {
    const key = `${e.name}\u0000${e.version}`;
    const build = isSetupQualifier(e.qualifier);
    const prev = byKey.get(key);
    if (prev && (prev.scope === undefined || build)) continue;
    const d: ManifestDeclaration = { name: e.name, constraint: `==${e.version}`, resolved: e.version, direct: false, manifestPath };
    if (build) d.scope = 'build';
    byKey.set(key, d);
  }
  return sortDecls([...byKey.values()]);
}

// ---------------------------------------------------------------- stack.yaml.lock
export interface StackLockSnapshot {
  /** As written in stack.yaml: "lts-24.66", "nightly-2026-11-27", or a URL / path. */
  original: string;
  /** The resolved snapshot URL, when the lock records one. */
  url?: string;
}
export interface StackLockGitPackage {
  name: string;
  version: string;
  repository: string;
  commit: string;
}
export interface StackLock {
  /** Hackage extra-deps: exact versions (revision / hash suffixes dropped). */
  hackage: { name: string; version: string }[];
  /** git / github extra-deps. Their version is the .cabal version at a commit, not a Hackage release. */
  git: StackLockGitPackage[];
  snapshots: StackLockSnapshot[];
}

/** "JuicyPixels-3.3.10@sha256:…,1234" or "aeson-2.2.3.0@rev:1" -> { name, version }. */
export function parsePackageIdentifier(id: string): { name: string; version: string } | null {
  const base = id.split('@', 1)[0]!.trim();
  const m = /^(.+)-((?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*))*)$/.exec(base);
  if (!m || !isHackagePackageName(m[1]!)) return null;
  return { name: m[1]!, version: m[2]! };
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const strOf = (v: unknown): string | undefined => (typeof v === 'string' ? v : typeof v === 'number' ? String(v) : undefined);

export function readStackLock(manifestPath: string, content: string): StackLock {
  let doc: unknown;
  assertYamlDepth(content, (reason) => new HackageManifestError(manifestPath, reason));
  try {
    doc = parseYaml(content);
  } catch (e) {
    throw new HackageManifestError(manifestPath, (e as Error).message);
  }
  const lock: StackLock = { hackage: [], git: [], snapshots: [] };
  if (doc === null || doc === undefined) return lock;
  if (!isObj(doc)) throw new HackageManifestError(manifestPath, 'not a YAML mapping');
  for (const p of Array.isArray(doc.packages) ? doc.packages : []) {
    if (!isObj(p)) continue;
    const completed = isObj(p.completed) ? p.completed : {};
    const original = isObj(p.original) ? p.original : {};
    const hackage = strOf(completed.hackage) ?? strOf(original.hackage);
    if (hackage !== undefined) {
      const id = parsePackageIdentifier(hackage);
      if (id) lock.hackage.push(id);
      continue;
    }
    const repo = strOf(completed.git) ?? (strOf(completed.github) !== undefined ? `https://github.com/${strOf(completed.github)}` : undefined);
    const name = strOf(completed.name), version = strOf(completed.version), commit = strOf(completed.commit);
    if (repo !== undefined && name !== undefined && version !== undefined && commit !== undefined) {
      lock.git.push({ name, version, repository: repo, commit });
    }
    // Archives (`url:`) and other locations are neither Hackage releases nor git pins: not reported.
  }
  for (const s of Array.isArray(doc.snapshots) ? doc.snapshots : []) {
    if (!isObj(s)) continue;
    const original = strOf(s.original) ?? (isObj(s.original) ? strOf(s.original.url) : undefined);
    if (original === undefined) continue;
    const url = isObj(s.completed) ? strOf(s.completed.url) : undefined;
    lock.snapshots.push(url !== undefined ? { original, url } : { original });
  }
  lock.hackage.sort((a, b) => cmpStr(a.name, b.name) || cmpStr(a.version, b.version));
  lock.git.sort((a, b) => cmpStr(a.name, b.name) || cmpStr(a.version, b.version));
  return lock;
}

/**
 * stack.yaml.lock: the Hackage `extra-deps` as exact declarations (`direct` false; stack builds an extra-dep only when
 * the plan needs it, and the lock has no graph). git/github extra-deps are skipped like Cargo's git packages: their
 * version names a commit, not a Hackage release (dogfood pandoc, bug 6). The ~200 snapshot packages are NOT in the
 * lock (it records only the snapshot's URL and hash); see `readStackLock(...).snapshots` and the README.
 */
export function parseStackLock(manifestPath: string, content: string): ManifestDeclaration[] {
  const seen = new Set<string>();
  const out: ManifestDeclaration[] = [];
  for (const p of readStackLock(manifestPath, content).hackage) {
    const key = `${p.name}\u0000${p.version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ name: p.name, constraint: `==${p.version}`, resolved: p.version, direct: false, manifestPath });
  }
  return sortDecls(out);
}

// ---------------------------------------------------------------- *.cabal
export type CabalSectionKind =
  | 'library' | 'executable' | 'test-suite' | 'benchmark' | 'foreign-library' | 'common' | 'custom-setup' | 'flag'
  | 'source-repository' | 'other';

export interface CabalDependency {
  name: string;
  /** Version range as written ("" when none, which Cabal reads as any version). */
  range: string;
  field: 'build-depends' | 'build-tool-depends' | 'setup-depends';
}
export interface CabalSection {
  kind: CabalSectionKind;
  /** Section argument (`library xml-light` -> "xml-light"); "" for the main library and custom-setup. */
  name: string;
  imports: string[];
  dependencies: CabalDependency[];
}
export interface CabalPackage {
  name: string;
  version: string;
  sections: CabalSection[];
}

const SECTION_KINDS: ReadonlySet<string> = new Set([
  'library', 'executable', 'test-suite', 'benchmark', 'foreign-library', 'common', 'custom-setup', 'flag', 'source-repository',
]);

/** `pkg`, `pkg:sublib`, `pkg:{a,b}` (build-depends) or `pkg:exe` (build-tool-depends) followed by an optional range. */
const DEP_RE = /^([A-Za-z0-9-]+)(?:\s*:\s*(?:\{[^}]*\}|[A-Za-z0-9-]+))?\s*(.*)$/s;

function parseDeps(manifestPath: string, value: string, field: CabalDependency['field']): CabalDependency[] {
  const out: CabalDependency[] = [];
  for (const item of splitTopLevelCommas(value)) {
    const m = DEP_RE.exec(item);
    if (!m || !isHackagePackageName(m[1]!)) throw new HackageManifestError(manifestPath, `unreadable ${field} entry ${JSON.stringify(item)}`);
    out.push({ name: m[1]!, range: normRange(m[2]!), field });
  }
  return out;
}

/**
 * Reads the package name, version and the dependency fields of every section. Conditionals (`if` / `elif` / `else`)
 * are flattened into their section: the result over-approximates (the union of all branches), as the dogfood report
 * recommends. The legacy `{ }` layout is not supported.
 */
export function readCabalFile(manifestPath: string, content: string): CabalPackage {
  const lines = cabalLines(content);
  const pkg: CabalPackage = { name: '', version: '', sections: [] };
  let section: CabalSection | null = null;
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i]!;
    const field = FIELD_RE.exec(l.text);
    if (l.indent === 0 && !field) {
      const [kw = '', ...rest] = l.text.split(/\s+/);
      const kind = kw.toLowerCase();
      section = { kind: SECTION_KINDS.has(kind) ? (kind as CabalSectionKind) : 'other', name: rest.join(' '), imports: [], dependencies: [] };
      pkg.sections.push(section);
      continue;
    }
    if (!field) continue;
    let value = field[2]!;
    while (i + 1 < lines.length && lines[i + 1]!.indent > l.indent) value += `\n${lines[++i]!.text}`;
    const fname = field[1]!.toLowerCase();
    if (l.indent === 0) {
      section = null; // a top-level field ends the previous section
      if (fname === 'name') pkg.name = value.trim();
      else if (fname === 'version') pkg.version = value.trim();
      continue;
    }
    if (!section) continue;
    if (fname === 'import') section.imports.push(...splitTopLevelCommas(value));
    else if (fname === 'build-depends' || fname === 'build-tool-depends' || fname === 'setup-depends') {
      section.dependencies.push(...parseDeps(manifestPath, value, fname));
    }
  }
  return pkg;
}

function scopeOf(kind: CabalSectionKind, field: CabalDependency['field']): Scope | null {
  if (field !== 'build-depends') return 'build';
  switch (kind) {
    case 'library': case 'executable': case 'foreign-library': return 'runtime';
    case 'test-suite': case 'benchmark': return 'development';
    case 'custom-setup': return 'build';
    default: return null;
  }
}

/** Constraints from several stanzas are intersected: a version that satisfies the result satisfies every stanza. */
function intersect(ranges: string[]): string {
  const distinct = [...new Set(ranges.filter((r) => r !== '' && r !== '-any'))].sort();
  if (distinct.length === 0) return ranges.includes('-any') ? '-any' : '';
  if (distinct.length === 1) return distinct[0]!;
  return distinct.map((r) => (r.includes('||') ? `(${r})` : r)).join(' && ');
}

export interface CabalManifestOptions {
  /**
   * Names of the project's other local packages (cabal.project `packages:`, stack.yaml `packages:`). Dependencies on
   * them are first-party and are not reported, like the package's own name and its internal libraries.
   */
  localPackages?: readonly string[];
  /**
   * Exact versions from the project context (`resolveCabalProject`: cabal.project.freeze, or stack.yaml
   * extra-deps over stack.yaml.lock). Used when no `lockfile` argument is given.
   */
  locked?: ReadonlyMap<string, string>;
  /**
   * Packages the project takes from git (cabal.project `source-repository-package`, stack.yaml `git:` extra-deps),
   * name -> `git:<repository>#<commit>`. Their version names a commit, not a Hackage release: never `resolved`, flagged
   * `nonRegistry` (dogfood pandoc, bug 6).
   */
  gitPackages?: ReadonlyMap<string, string>;
}

/**
 * A Hackage declaration. `nonRegistry` is what inventory reconcile reads beyond ManifestDeclaration.
 * TODO(contract-change): `nonRegistry` is still requested on ManifestDeclaration (WP-31; pub and swift do the same).
 */
export interface HackageDeclaration extends ManifestDeclaration {
  nonRegistry?: boolean;
}

/**
 * *.cabal: one declaration per Hackage dependency, all `direct`. Scope: `runtime` (library, executable,
 * foreign-library), `development` (test-suite, benchmark), `build` (custom-setup `setup-depends`, and
 * `build-tool-depends` tools); the strongest wins when a package appears in several stanzas. `common` stanzas count
 * through the sections that `import:` them (an unused common stanza is not built and contributes nothing). The
 * package itself, its internal libraries and `localPackages` are skipped. With a lockfile (cabal.project.freeze or
 * stack.yaml.lock), `resolved` is the locked version.
 */
export function parseCabalFile(
  manifestPath: string, content: string, lockfile?: { path: string; content: string }, opts: CabalManifestOptions = {},
): ManifestDeclaration[] {
  const pkg = readCabalFile(manifestPath, content);
  const firstParty = new Set<string>([pkg.name, ...(opts.localPackages ?? [])]);
  for (const s of pkg.sections) if (s.kind === 'library' && s.name !== '') firstParty.add(s.name);
  const commons = new Map(pkg.sections.filter((s) => s.kind === 'common').map((s) => [s.name, s]));

  const acc = new Map<string, { ranges: string[]; scope: Scope }>();
  const add = (d: CabalDependency, kind: CabalSectionKind) => {
    const scope = scopeOf(kind, d.field);
    if (scope === null || firstParty.has(d.name)) return;
    const cur = acc.get(d.name);
    if (!cur) acc.set(d.name, { ranges: [d.range], scope });
    else {
      cur.ranges.push(d.range);
      if (SCOPE_RANK[scope] < SCOPE_RANK[cur.scope]) cur.scope = scope;
    }
  };
  for (const s of pkg.sections) {
    if (s.kind === 'common' || s.kind === 'flag' || s.kind === 'source-repository' || s.kind === 'other') continue;
    const visited = new Set<string>();
    const visit = (sec: CabalSection) => {
      for (const d of sec.dependencies) add(d, s.kind);
      for (const imp of sec.imports) {
        const c = commons.get(imp);
        if (c && !visited.has(imp)) { visited.add(imp); visit(c); }
      }
    };
    visit(s);
  }

  const locked = lockfile ? lockedVersions(lockfile) : opts.locked ?? new Map<string, string>();
  const out: HackageDeclaration[] = [];
  for (const [name, { ranges, scope }] of acc) {
    const d: HackageDeclaration = { name, constraint: intersect(ranges), direct: true, manifestPath, scope };
    const git = opts.gitPackages?.get(name);
    const r = locked.get(name);
    if (git !== undefined) d.nonRegistry = true;
    else if (r !== undefined) d.resolved = r;
    out.push(d);
  }
  return sortDecls(out);
}

/** name -> version from a freeze (unqualified / `any.` pins first) or a stack.yaml.lock (Hackage extra-deps). */
function lockedVersions(lockfile: { path: string; content: string }): Map<string, string> {
  const base = lockfile.path.slice(lockfile.path.lastIndexOf('/') + 1);
  const out = new Map<string, string>();
  if (base === 'stack.yaml.lock') {
    for (const p of readStackLock(lockfile.path, lockfile.content).hackage) if (!out.has(p.name)) out.set(p.name, p.version);
    return out;
  }
  const entries = readFreeze(lockfile.path, lockfile.content);
  for (const e of entries) if (!isSetupQualifier(e.qualifier) && !out.has(e.name)) out.set(e.name, e.version);
  for (const e of entries) if (!out.has(e.name)) out.set(e.name, e.version);
  return out;
}

// ---------------------------------------------------------------- project files: stack.yaml, cabal.project
/** A package taken from git instead of Hackage. */
export interface HaskellGitPin {
  repository: string;
  commit: string;
  /** Sub-directories holding the packages (`subdirs:` / `subdir:`); empty = the repository root. */
  subdirs: string[];
}

export interface StackYaml {
  /** `resolver:` / `snapshot:` as written (`lts-24.66`, `nightly-…`, a URL). */
  resolver?: string;
  /** Local package directories (`packages:`; stack's default is `.`). */
  packages: string[];
  /** Versioned Hackage `extra-deps` (`name-1.2.3`, revision / hash suffixes dropped). */
  hackage: { name: string; version: string }[];
  /** `git:` / `github:` extra-deps. */
  git: HaskellGitPin[];
}

/**
 * stack.yaml: the resolver, local packages and the `extra-deps`. A versioned extra-dep is an exact pin that stack uses
 * instead of the snapshot's version, so it is as good as a lockfile entry. Local-path and archive (`url:`) extra-deps
 * are neither Hackage releases nor git pins and are skipped. The snapshot's own ~200 packages are NOT resolved here:
 * that needs the snapshot (`https://www.stackage.org/<lts>/cabal.config`) and the GHC boot table (inventory work,
 * dogfood pandoc bug 4).
 */
export function readStackYaml(manifestPath: string, content: string): StackYaml {
  let doc: unknown;
  assertYamlDepth(content, (reason) => new HackageManifestError(manifestPath, reason));
  try {
    doc = parseYaml(content);
  } catch (e) {
    throw new HackageManifestError(manifestPath, (e as Error).message);
  }
  const out: StackYaml = { packages: [], hackage: [], git: [] };
  if (doc === null || doc === undefined) return { ...out, packages: ['.'] };
  if (!isObj(doc)) throw new HackageManifestError(manifestPath, 'not a YAML mapping');
  const resolver = strOf(doc.resolver) ?? strOf(doc.snapshot) ?? (isObj(doc.snapshot) ? strOf(doc.snapshot.url) : undefined);
  if (resolver !== undefined) out.resolver = resolver;
  out.packages = Array.isArray(doc.packages) ? doc.packages.map(strOf).filter((p): p is string => p !== undefined) : ['.'];
  for (const e of Array.isArray(doc['extra-deps']) ? doc['extra-deps'] : []) {
    const id = typeof e === 'string' ? e : isObj(e) ? strOf(e.hackage) : undefined;
    if (id !== undefined) {
      const p = parsePackageIdentifier(id);
      if (p) out.hackage.push(p);
      continue;
    }
    if (!isObj(e)) continue;
    const repository = strOf(e.git) ?? (strOf(e.github) !== undefined ? `https://github.com/${strOf(e.github)}` : undefined);
    const commit = strOf(e.commit);
    if (repository === undefined || commit === undefined) continue;
    const subdirs = Array.isArray(e.subdirs) ? e.subdirs.map(strOf).filter((x): x is string => x !== undefined) : [];
    out.git.push({ repository, commit, subdirs });
  }
  out.hackage.sort((a, b) => cmpStr(a.name, b.name) || cmpStr(a.version, b.version));
  return out;
}

export interface CabalProject {
  /** `packages:` and `optional-packages:` entries (directories, `.cabal` files or globs). */
  packages: string[];
  /** Top-level `source-repository-package` stanzas. Ones under a conditional (`if arch(wasm32)`) are skipped. */
  git: HaskellGitPin[];
}

/** cabal.project: local packages and top-level git packages. Other fields (flags, constraints) are ignored. */
export function readCabalProject(_manifestPath: string, content: string): CabalProject {
  const lines = cabalLines(content);
  const out: CabalProject = { packages: [], git: [] };
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i]!;
    if (l.indent !== 0) continue;
    const field = FIELD_RE.exec(l.text);
    if (field) {
      const fname = field[1]!.toLowerCase();
      let value = field[2]!;
      while (i + 1 < lines.length && lines[i + 1]!.indent > 0) value += `\n${lines[++i]!.text}`;
      if (fname === 'packages' || fname === 'optional-packages') out.packages.push(...value.split(/[\s,]+/).filter((x) => x !== ''));
      continue;
    }
    if (l.text.toLowerCase() !== 'source-repository-package') continue;
    const f: Record<string, string> = {};
    while (i + 1 < lines.length && lines[i + 1]!.indent > 0) {
      const m = FIELD_RE.exec(lines[++i]!.text);
      if (m) f[m[1]!.toLowerCase()] = m[2]!.trim();
    }
    if (f.location && f.tag) out.git.push({ repository: f.location, commit: f.tag, subdirs: (f.subdir ?? '').split(/\s+/).filter((x) => x !== '') });
  }
  return out;
}

/**
 * The package names a git pin provides, as far as the project files tell: the sub-directory names, or the repository
 * name. An approximation (the real name is in the repository's .cabal file), but Haskell repositories almost always
 * name the directory after the package (texmath.git -> texmath, commonmark-hs.git subdir commonmark -> commonmark).
 */
export function gitPinPackageNames(pin: HaskellGitPin): string[] {
  const last = (p: string) => p.replace(/\/+$/, '').split('/').pop() ?? '';
  const names = pin.subdirs.length ? pin.subdirs.map(last) : [last(pin.repository).replace(/\.git$/, '')];
  return [...new Set(names.filter(isHackagePackageName))].sort(cmpStr);
}

/** Read access to the repository's other files (inventory's ManifestFiles, confined to the checkout). */
export interface HaskellProjectFiles {
  read(relPath: string): string | undefined;
  listDirs?(relDir: string): string[];
}

export interface CabalProjectContext {
  /** Directory of the project files ("" = repository root). */
  root: string;
  /** The project files that were read, repo-relative. */
  sources: string[];
  resolver?: string;
  locked: Map<string, string>;
  gitPackages: Map<string, string>;
  /** Local package directories, repo-relative ("" = root). */
  localDirs: string[];
}

const PROJECT_FILES = ['cabal.project.freeze', 'stack.yaml.lock', 'stack.yaml', 'cabal.project'] as const;
const dirOf = (p: string) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '');
const joinRel = (...parts: string[]) => {
  const out: string[] = [];
  for (const seg of parts.join('/').split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') return undefined; // never outside the project
    out.push(seg);
  }
  return out.join('/');
};

/**
 * The project a `.cabal` file belongs to and what it pins, from files only (nothing is run, nothing fetched).
 * The project root is the nearest directory at or above the `.cabal` holding `cabal.project.freeze`,
 * `stack.yaml.lock`, `stack.yaml` or `cabal.project`. Pins: a freeze wins (it is what `cabal build` uses); otherwise
 * stack.yaml's versioned extra-deps over stack.yaml.lock's. Undefined when there is no project file.
 */
export function resolveCabalProject(cabalPath: string, files: HaskellProjectFiles): CabalProjectContext | undefined {
  let dir: string | undefined = dirOf(cabalPath);
  let found: Partial<Record<(typeof PROJECT_FILES)[number], string>> | undefined;
  for (;;) {
    const here: Partial<Record<(typeof PROJECT_FILES)[number], string>> = {};
    for (const f of PROJECT_FILES) {
      const c = files.read(dir ? `${dir}/${f}` : f);
      if (c !== undefined) here[f] = c;
    }
    if (Object.keys(here).length) { found = here; break; }
    if (dir === '') break;
    dir = dirOf(dir);
  }
  if (!found || dir === undefined) return undefined;
  const at = (f: string) => (dir ? `${dir}/${f}` : f);
  const ctx: CabalProjectContext = { root: dir, sources: [], locked: new Map(), gitPackages: new Map(), localDirs: [] };
  const pins: HaskellGitPin[] = [];
  const localEntries: string[] = [];
  if (found['cabal.project'] !== undefined) {
    ctx.sources.push(at('cabal.project'));
    const p = readCabalProject(at('cabal.project'), found['cabal.project']);
    localEntries.push(...p.packages);
    pins.push(...p.git);
  }
  let stack: StackYaml | undefined;
  if (found['stack.yaml'] !== undefined) {
    ctx.sources.push(at('stack.yaml'));
    stack = readStackYaml(at('stack.yaml'), found['stack.yaml']);
    localEntries.push(...stack.packages);
    pins.push(...stack.git);
    if (stack.resolver !== undefined) ctx.resolver = stack.resolver;
  }
  if (found['cabal.project.freeze'] !== undefined) {
    ctx.sources.push(at('cabal.project.freeze'));
    for (const [n, v] of lockedVersions({ path: at('cabal.project.freeze'), content: found['cabal.project.freeze'] })) ctx.locked.set(n, v);
  } else {
    if (found['stack.yaml.lock'] !== undefined) {
      ctx.sources.push(at('stack.yaml.lock'));
      const lock = readStackLock(at('stack.yaml.lock'), found['stack.yaml.lock']);
      for (const p of lock.hackage) if (!ctx.locked.has(p.name)) ctx.locked.set(p.name, p.version);
      for (const g of lock.git) if (!ctx.gitPackages.has(g.name)) ctx.gitPackages.set(g.name, `git:${g.repository}#${g.commit}`);
    }
    // stack.yaml is the source of stack.yaml.lock: its explicit pin wins over a stale lock.
    for (const p of stack?.hackage ?? []) ctx.locked.set(p.name, p.version);
  }
  for (const pin of pins) for (const n of gitPinPackageNames(pin)) if (!ctx.gitPackages.has(n)) ctx.gitPackages.set(n, `git:${pin.repository}#${pin.commit}`);
  if (!localEntries.length) localEntries.push('.');
  const dirs = new Set<string>();
  for (const raw of localEntries) {
    const e = raw.replace(/^["']|["']$/g, '');
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(e) || /\.(tar\.gz|tgz|zip)$/i.test(e)) continue; // remote tarballs
    const d = e.endsWith('.cabal') ? dirOf(e) : e.replace(/\/+$/, '');
    if (!d.includes('*')) {
      const j = joinRel(dir, d);
      if (j !== undefined) dirs.add(j);
      continue;
    }
    // `foo/*` and `*/*.cabal`: one glob segment, expanded through the directory listing.
    const segs = d.split('/');
    const star = segs.findIndex((s) => s.includes('*'));
    if (star !== segs.length - 1 || !files.listDirs) continue;
    const parent = joinRel(dir, ...segs.slice(0, star));
    if (parent === undefined) continue;
    const re = new RegExp(`^${segs[star]!.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`);
    for (const sub of files.listDirs(parent)) if (re.test(sub)) dirs.add(joinRel(parent, sub)!);
  }
  ctx.localDirs = [...dirs].sort(cmpStr);
  return ctx;
}

/** Which parser handles a file name (basename). */
export function hackageManifestKind(basename: string): 'cabal' | 'freeze' | 'stack-lock' | null {
  if (basename === 'stack.yaml.lock') return 'stack-lock';
  if (basename === 'cabal.config' || /^cabal\.project(?:\.[^/]+)?\.freeze$/.test(basename)) return 'freeze';
  if (/^[^/]+\.cabal$/.test(basename)) return 'cabal';
  return null;
}
