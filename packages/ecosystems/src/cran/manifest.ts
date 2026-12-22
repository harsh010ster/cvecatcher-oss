/**
 * R manifests for reconcile and Fix: renv.lock, DESCRIPTION and the legacy packrat/packrat.lock.
 * Pure: output depends only on the inputs and is sorted by package name (byte order).
 *
 * Dogfood r-renv (a test scan of r-renv) decided the rules:
 *   - only CRAN-repository entries carry CRAN versions. GitHub/GitLab/Bitbucket/git/URL/Local entries and r-universe
 *     repositories are not CRAN releases (`purrr 0.3.4.9000` from GitHub): never matched as CRAN versions
 *     (`nonRegistry` in the lockfile view, left out of the plain manifest view). Bioconductor entries are left out
 *     (OSV has no Bioconductor ecosystem); `readRenvLock` still lists them so inventory can report a gap.
 *   - directness: a sibling DESCRIPTION decides when present (Depends/Imports/LinkingTo = runtime,
 *     Suggests = development, Enhances = optional); else the renv >= 1.0 `Requirements` graph roots; else (renv 0.x
 *     lockfiles have no graph) every entry is direct.
 *   - the project itself (the entry whose name is the DESCRIPTION `Package`) is first-party and never declared.
 *   - real lockfiles are not always strict JSON (`"OS_type": NA`): bare `NA` outside strings reads as null.
 */
import type { ManifestDeclaration } from '@cvecatcher/contracts';
import type { LockfileDeclaration, ManifestFiles } from '../npm/lockfiles.js';

export class CranManifestError extends Error {
  constructor(readonly manifestPath: string, message: string) {
    super(`cran: ${manifestPath}: ${message}`);
    this.name = 'CranManifestError';
  }
}

/**
 * Packages that ship with R itself (priority "base"). They are not on CRAN as separate packages, so declarations
 * never name them. Recommended packages (MASS, Matrix, lattice, ...) ARE on CRAN and are kept.
 */
export const R_BASE_PACKAGES: ReadonlySet<string> = new Set([
  'R', 'base', 'compiler', 'datasets', 'grDevices', 'graphics', 'grid', 'methods', 'parallel', 'splines', 'stats',
  'stats4', 'tcltk', 'tools', 'translations', 'utils',
]);

/** R package names: letters, digits and dots, starting with a letter, not ending in a dot, at least two characters. */
export const R_PACKAGE_NAME = /^[A-Za-z][A-Za-z0-9.]*[A-Za-z0-9]$/;

const cmpStr = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const dirOf = (p: string) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/') + 1) : '');
const baseOf = (p: string) => p.slice(p.lastIndexOf('/') + 1);
const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const str = (v: unknown): string | undefined => (typeof v === 'string' ? v : undefined);

// ---------------------------------------------------------------- lenient JSON
/**
 * JSON.parse that reads R's bare `NA` (outside strings) as null (dogfood bug 6: tidyverse/datascience-box has
 * `"OS_type": NA`). Anything else that is not JSON throws CranManifestError with the line number.
 */
export function parseRenvJson(manifestPath: string, text: string): unknown {
  let out = '';
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (inString) {
      out += ch;
      if (ch === '\\') { out += text[++i] ?? ''; continue; }
      if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') { inString = true; out += ch; continue; }
    if (ch === 'N' && text[i + 1] === 'A' && !/[A-Za-z0-9_]/.test(text[i + 2] ?? '') && !/[A-Za-z0-9_]/.test(text[i - 1] ?? '')) {
      out += 'null';
      i++;
      continue;
    }
    out += ch;
  }
  try {
    return JSON.parse(out);
  } catch (e) {
    const m = /position (\d+)/.exec((e as Error).message);
    const line = m ? out.slice(0, Number(m[1])).split('\n').length : undefined;
    throw new CranManifestError(manifestPath, `invalid JSON${line ? ` (line ${line})` : ''}`);
  }
}

// ---------------------------------------------------------------- renv.lock
/** Where a lockfile entry comes from. Only 'cran' entries carry CRAN versions. */
export type RenvSourceKind = 'cran' | 'bioconductor' | 'remote';

export interface RenvPackage {
  name: string;
  version: string;
  kind: RenvSourceKind;
  /** `Source` as written ("Repository", "GitHub", "Bioconductor", ...). */
  source: string;
  /** `Repository` name for repository entries ("CRAN", "P3M", "RSPM", ...). */
  repository?: string;
  /** renv >= 1.0 dependency graph (package names; may include base packages and "R"). */
  requirements?: string[];
}

export interface RenvLock {
  /** `R.Version`, e.g. "4.4.0" (used to filter fixes by `Depends: R (>= x)`). */
  rVersion?: string;
  packages: RenvPackage[];
}

/** Repository URLs that are not CRAN even when renv records `Source: Repository`. */
const NON_CRAN_REPO_URL = /(^|[./])r-universe\.dev(\/|$)|bioconductor\.org/i;
const BIOC_REPO_NAME = /^BioC/i;
const REMOTE_SOURCES = new Set(['github', 'gitlab', 'bitbucket', 'git', 'url', 'local', 'svn', 'xgit', 'remote']);

function classify(entry: Record<string, unknown>, repoUrls: ReadonlyMap<string, string>): RenvSourceKind {
  const source = (str(entry.Source) ?? '').toLowerCase();
  if (source === 'bioconductor') return 'bioconductor';
  if (REMOTE_SOURCES.has(source)) return 'remote';
  if (source === 'repository' || source === 'cran') {
    const repo = str(entry.Repository);
    if (repo && BIOC_REPO_NAME.test(repo)) return 'bioconductor';
    const url = repo ? repoUrls.get(repo) : undefined;
    if (url && /bioconductor\.org/i.test(url)) return 'bioconductor';
    if (url && NON_CRAN_REPO_URL.test(url)) return 'remote';
    return 'cran';
  }
  // Unknown or missing Source: a GitHub-style remote still says so in RemoteType.
  return str(entry.RemoteType) ? 'remote' : 'cran';
}

/** Every entry of a renv.lock (any renv version), sorted by name. Throws CranManifestError on malformed files. */
export function readRenvLock(manifestPath: string, content: string): RenvLock {
  const doc = parseRenvJson(manifestPath, content);
  if (!isRecord(doc)) throw new CranManifestError(manifestPath, 'not a renv lockfile (expected a JSON object)');
  const r = isRecord(doc.R) ? doc.R : {};
  const repoUrls = new Map<string, string>();
  for (const repo of Array.isArray(r.Repositories) ? r.Repositories : []) {
    if (isRecord(repo) && str(repo.Name) && str(repo.URL)) repoUrls.set(repo.Name as string, repo.URL as string);
  }
  const pkgs = doc.Packages;
  if (pkgs !== undefined && !isRecord(pkgs)) throw new CranManifestError(manifestPath, '"Packages" is not an object');
  const out: RenvPackage[] = [];
  for (const [key, entry] of Object.entries(pkgs ?? {})) {
    if (!isRecord(entry)) continue;
    const name = str(entry.Package) ?? key;
    const version = str(entry.Version);
    if (!version || !R_PACKAGE_NAME.test(name)) continue;
    const p: RenvPackage = { name, version, kind: classify(entry, repoUrls), source: str(entry.Source) ?? '' };
    const repo = str(entry.Repository);
    if (repo) p.repository = repo;
    if (Array.isArray(entry.Requirements)) p.requirements = entry.Requirements.filter((x): x is string => typeof x === 'string').sort(cmpStr);
    out.push(p);
  }
  const lock: RenvLock = { packages: out.sort((a, b) => cmpStr(a.name, b.name)) };
  const rv = str(r.Version);
  if (rv) lock.rVersion = rv;
  return lock;
}

type Scope = NonNullable<LockfileDeclaration['scope']>;
const SCOPE_RANK: Record<Scope, number> = { runtime: 3, optional: 2, development: 1 };
const stronger = (a: Scope | undefined, b: Scope): Scope => (a === undefined || SCOPE_RANK[b] > SCOPE_RANK[a] ? b : a);

/**
 * Scope of every lock entry reachable from the direct packages through the `Requirements` graph: runtime when a
 * runtime direct dependency pulls it in, else optional, else development. Entries not reached get no scope.
 */
function propagateScopes(packages: readonly RenvPackage[], direct: ReadonlyMap<string, Scope>): Map<string, Scope> {
  const byName = new Map(packages.map((p) => [p.name, p]));
  const scope = new Map<string, Scope>();
  for (const s of ['runtime', 'optional', 'development'] as const) {
    const queue = [...direct].filter(([, d]) => d === s).map(([n]) => n).sort(cmpStr);
    while (queue.length) {
      const n = queue.shift()!;
      if (scope.has(n)) continue;
      scope.set(n, s);
      for (const req of byName.get(n)?.requirements ?? []) if (!scope.has(req) && byName.has(req)) queue.push(req);
    }
  }
  return scope;
}

export interface RenvLockOptions {
  /** Content of the sibling DESCRIPTION, when the project is an R package. Decides directness and the self entry. */
  description?: string;
  /** Keep remote (GitHub, r-universe, ...) entries as `nonRegistry` declarations. Default false. */
  includeRemote?: boolean;
}

/**
 * Declarations of a renv.lock. Every CRAN entry is exact (`constraint` "== version", `resolved` version).
 * See the module comment for directness, self entries and non-CRAN sources.
 */
export function parseRenvLock(manifestPath: string, content: string, opts: RenvLockOptions = {}): LockfileDeclaration[] {
  const lock = readRenvLock(manifestPath, content);
  const desc = opts.description !== undefined ? readDescription(opts.description) : undefined;
  const self = desc?.package;
  const packages = lock.packages.filter((p) => p.name !== self && !R_BASE_PACKAGES.has(p.name));

  let direct: Map<string, Scope> | undefined;
  let scopes = new Map<string, Scope>();
  if (desc?.package) {
    direct = new Map(desc.dependencies.map((d) => [d.name, d.scope]));
    scopes = propagateScopes(packages, direct);
  } else if (packages.some((p) => p.requirements !== undefined)) {
    const required = new Set(packages.flatMap((p) => (p.requirements ?? []).filter((r) => r !== p.name)));
    direct = new Map(packages.filter((p) => !required.has(p.name)).map((p) => [p.name, 'runtime' as Scope]));
  }

  const out: LockfileDeclaration[] = [];
  for (const p of packages) {
    if (p.kind === 'bioconductor' || (p.kind === 'remote' && !opts.includeRemote)) continue;
    const d: LockfileDeclaration = {
      name: p.name, constraint: `== ${p.version}`, resolved: p.version, direct: direct ? direct.has(p.name) : true, manifestPath,
    };
    const scope = desc?.package ? scopes.get(p.name) : undefined;
    if (scope) d.scope = scope;
    if (p.kind === 'remote') d.nonRegistry = true;
    out.push(d);
  }
  return out;
}

/** renv.lock as an authoritative lockfile: reads the sibling DESCRIPTION through `files` and keeps remote entries. */
export function parseRenvLockfile(manifestPath: string, content: string, files?: ManifestFiles): LockfileDeclaration[] {
  const description = files?.read(`${dirOf(manifestPath)}DESCRIPTION`);
  return parseRenvLock(manifestPath, content, { ...(description !== undefined ? { description } : {}), includeRemote: true });
}

// ---------------------------------------------------------------- DESCRIPTION (Debian control format)
/** Reads the first DCF paragraph: "Field: value" lines, continuation lines start with whitespace. */
export function parseDcf(text: string): Record<string, string> {
  const fields: Record<string, string> = {};
  let current: string | undefined;
  for (const raw of text.replace(/^﻿/, '').split(/\r?\n/)) {
    if (raw.trim() === '') {
      if (Object.keys(fields).length) break;
      continue;
    }
    if (/^[ \t]/.test(raw)) {
      if (current !== undefined) fields[current] += `\n${raw.trim()}`;
      continue;
    }
    const m = /^([^\s:][^:]*):[ \t]*(.*)$/.exec(raw);
    if (!m) { current = undefined; continue; }
    current = m[1]!.trim();
    fields[current] = m[2]!.trim();
  }
  return fields;
}

/** Splits a list of DCF records (packrat.lock, PACKAGES): paragraphs separated by blank lines. */
export function parseDcfRecords(text: string): Record<string, string>[] {
  return text.replace(/^﻿/, '').split(/\r?\n[ \t]*\r?\n/).map(parseDcf).filter((r) => Object.keys(r).length > 0);
}

export interface DescriptionDependency {
  name: string;
  /** Requirements joined with ", " (">= 1.0, < 2.0"); "*" when none. */
  constraint: string;
  scope: Scope;
  /** Fields that list it (Depends, Imports, LinkingTo, Suggests, Enhances). */
  fields: string[];
}

export interface Description {
  /** `Package` (absent for a DESCRIPTION that is not an R package, e.g. a plain project or a Debian file). */
  package?: string;
  version?: string;
  /** `Depends: R (>= x)` requirement, when present. */
  rConstraint?: string;
  dependencies: DescriptionDependency[];
  /** Package names overridden by `Remotes` (installed from GitHub & co., not CRAN). */
  remotes: string[];
}

const FIELD_SCOPE: [string, Scope][] = [['Depends', 'runtime'], ['Imports', 'runtime'], ['LinkingTo', 'runtime'], ['Suggests', 'development'], ['Enhances', 'optional']];

/** Parses "pkg (>= 1.0), other,\n third (< 2)" into names and requirement strings. */
export function parseDependencyField(value: string): { name: string; requirement?: string }[] {
  const out: { name: string; requirement?: string }[] = [];
  for (const raw of value.split(',')) {
    const item = raw.replace(/\s+/g, ' ').trim();
    if (!item) continue;
    const m = /^([A-Za-z][A-Za-z0-9.]*)\s*(?:\(\s*([^)]*?)\s*\))?$/.exec(item);
    if (!m) continue;
    const req = m[2]?.replace(/^(>=|<=|==|!=|>|<)\s*/, '$1 ');
    out.push(req ? { name: m[1]!, requirement: req } : { name: m[1]! });
  }
  return out;
}

/** Package name a `Remotes` entry installs ("tidyverse/purrr", "github::r-lib/gh@v1", "pkg=user/repo/sub", "url::..."). */
export function remotePackageName(entry: string): string | undefined {
  const e = entry.trim();
  const named = /^([A-Za-z][A-Za-z0-9.]*)=/.exec(e);
  if (named) return named[1];
  const body = e.replace(/^[a-z]+::/, '').replace(/[@#].*$/, '').replace(/\.git$/, '').replace(/\/+$/, '');
  const parts = body.split('/').filter(Boolean);
  if (/^[a-z]+::/.test(e) && /^(url|local)::/.test(e)) {
    const last = parts[parts.length - 1]?.replace(/(_[\d.-]+)?\.(tar\.gz|tgz|zip)$/, '');
    return last && R_PACKAGE_NAME.test(last) ? last : undefined;
  }
  // user/repo[/subdir]: the package is the last path segment.
  const name = parts.length >= 2 ? parts[parts.length - 1] : undefined;
  return name && R_PACKAGE_NAME.test(name) ? name : undefined;
}

/** Reads a DESCRIPTION. Base packages and "R" are not dependencies (R's own requirement goes to `rConstraint`). */
export function readDescription(content: string): Description {
  const f = parseDcf(content);
  const deps = new Map<string, { reqs: string[]; scope: Scope; fields: string[] }>();
  let rConstraint: string | undefined;
  for (const [field, scope] of FIELD_SCOPE) {
    const value = f[field];
    if (!value) continue;
    for (const d of parseDependencyField(value)) {
      if (d.name === 'R') { if (d.requirement) rConstraint = d.requirement; continue; }
      if (R_BASE_PACKAGES.has(d.name) || !R_PACKAGE_NAME.test(d.name)) continue;
      const cur = deps.get(d.name) ?? { reqs: [], scope, fields: [] };
      cur.scope = stronger(cur.scope, scope);
      if (!cur.fields.includes(field)) cur.fields.push(field);
      if (d.requirement && !cur.reqs.includes(d.requirement)) cur.reqs.push(d.requirement);
      deps.set(d.name, cur);
    }
  }
  const remotes = (f.Remotes ?? '').split(',').map(remotePackageName).filter((n): n is string => n !== undefined);
  const out: Description = {
    dependencies: [...deps].sort(([a], [b]) => cmpStr(a, b)).map(([name, d]) => ({
      name, constraint: d.reqs.length ? d.reqs.join(', ') : '*', scope: d.scope, fields: d.fields,
    })),
    remotes: [...new Set(remotes)].sort(cmpStr),
  };
  if (f.Package && R_PACKAGE_NAME.test(f.Package)) out.package = f.Package;
  if (f.Version) out.version = f.Version;
  if (rConstraint) out.rConstraint = rConstraint;
  return out;
}

/**
 * Direct declarations of a DESCRIPTION. `lockfile` (a sibling renv.lock or packrat.lock) fills `resolved` with the
 * locked CRAN version. Packages overridden by `Remotes` are `nonRegistry` and never get a CRAN `resolved`.
 * A DESCRIPTION without a `Package` field is not an R package: no declarations.
 */
export function parseDescription(manifestPath: string, content: string, lockfile?: { path: string; content: string }): LockfileDeclaration[] {
  const desc = readDescription(content);
  if (!desc.package) return [];
  const locked = new Map<string, { version: string; cran: boolean }>();
  if (lockfile) {
    const base = baseOf(lockfile.path);
    const entries = base === 'packrat.lock'
      ? readPackratLock(lockfile.path, lockfile.content).map((p) => ({ name: p.name, version: p.version, cran: p.kind === 'cran' }))
      : readRenvLock(lockfile.path, lockfile.content).packages.map((p) => ({ name: p.name, version: p.version, cran: p.kind === 'cran' }));
    for (const e of entries) locked.set(e.name, { version: e.version, cran: e.cran });
  }
  const remotes = new Set(desc.remotes);
  return desc.dependencies.map((d) => {
    const out: LockfileDeclaration = { name: d.name, constraint: d.constraint, direct: true, manifestPath, scope: d.scope };
    const l = locked.get(d.name);
    if (remotes.has(d.name) || (l && !l.cran)) out.nonRegistry = true;
    else if (l) out.resolved = l.version;
    return out;
  });
}

// ---------------------------------------------------------------- packrat/packrat.lock (legacy)
/** Entries of a packrat.lock (DCF records after the header record). */
export function readPackratLock(manifestPath: string, content: string): RenvPackage[] {
  const records = parseDcfRecords(content);
  if (!records.length || records[0]!.PackratFormat === undefined) throw new CranManifestError(manifestPath, 'not a packrat lockfile (no PackratFormat header)');
  const out: RenvPackage[] = [];
  for (const r of records.slice(1)) {
    const name = r.Package;
    const version = r.Version;
    if (!name || !version || !R_PACKAGE_NAME.test(name)) continue;
    const source = r.Source ?? '';
    const kind: RenvSourceKind = /^bioc/i.test(source) ? 'bioconductor' : /^cran$/i.test(source) ? 'cran' : 'remote';
    const p: RenvPackage = { name, version, kind, source };
    if (r.Requires) p.requirements = r.Requires.split(',').map((x) => x.trim()).filter(Boolean).sort(cmpStr);
    out.push(p);
  }
  return out.sort((a, b) => cmpStr(a.name, b.name));
}

/** packrat.lock declarations: CRAN entries only, direct = not required by another entry. */
export function parsePackratLock(manifestPath: string, content: string): ManifestDeclaration[] {
  const pkgs = readPackratLock(manifestPath, content).filter((p) => !R_BASE_PACKAGES.has(p.name));
  const required = new Set(pkgs.flatMap((p) => p.requirements ?? []));
  return pkgs
    .filter((p) => p.kind === 'cran')
    .map((p) => ({ name: p.name, constraint: `== ${p.version}`, resolved: p.version, direct: !required.has(p.name), manifestPath }));
}

/** True for file paths this module parses. */
export function isCranManifest(path: string): boolean {
  const base = baseOf(path);
  return base === 'renv.lock' || base === 'DESCRIPTION' || /(^|\/)packrat\/packrat\.lock$/.test(path);
}
