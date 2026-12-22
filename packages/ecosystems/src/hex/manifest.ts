import { basename } from 'node:path';
import type { ManifestDeclaration } from '@cvecatcher/contracts';
import { ManifestParseError } from '../npm/manifest.js';
import { listNames } from '../cargo/manifest.js';
import { TermParser, TermSyntaxError, atom, keywords, parseTerm, str, type Term } from './terms.js';

/** The public Hex repository as written in mix.lock. Anything else ("hexpm:acme", a self-hosted repo) is private. */
export const PUBLIC_HEX_REPO = 'hexpm';

export interface MixLockDependency {
  /** App name of the dependency (the key it has in mix.lock). */
  app: string;
  /** Hex package name (`hex: :hpack_erl`); defaults to the app name. */
  name: string;
  requirement?: string;
  optional: boolean;
}

export type MixLockEntry =
  | {
    kind: 'hex';
    /** mix.lock key = OTP application name (e.g. "hpack"). */
    app: string;
    /** Hex package name, which advisories use (e.g. "hpack_erl"). */
    name: string;
    version: string;
    /** "hexpm" for public packages; "hexpm:<org>" or another repo name for private ones. */
    repo: string;
    deps: MixLockDependency[];
  }
  | { kind: 'git'; app: string; url: string; ref: string }
  | { kind: 'other'; app: string; scm: string };

/**
 * Reads mix.lock (an Elixir map literal) without evaluating it. Entries:
 *   "app": {:hex, :pkg, "ver", "inner", [:mix], [deps], "hexpm", "outer"}   (older locks omit the trailing fields)
 *   "app": {:git, "url", "sha", [branch: "main"]}
 * Sorted by app name.
 */
export function parseMixLock(lockPath: string, content: string): MixLockEntry[] {
  let doc: Term;
  try {
    doc = parseTerm(content);
  } catch (e) {
    throw new ManifestParseError(lockPath, e instanceof TermSyntaxError ? `${e.message} at offset ${e.offset}` : 'invalid mix.lock');
  }
  if (doc.t !== 'map') throw new ManifestParseError(lockPath, 'not a mix.lock map');
  const out: MixLockEntry[] = [];
  for (const [k, v] of doc.entries) {
    const app = str(k) ?? atom(k);
    if (!app || v.t !== 'tuple') continue;
    const [scmT, ...rest] = v.items;
    const scm = atom(scmT);
    if (scm === 'hex') {
      const name = atom(rest[0]) ?? app;
      const version = str(rest[1]);
      if (!version) continue;
      const depsT = rest[4];
      const deps: MixLockDependency[] = [];
      if (depsT?.t === 'list') {
        for (const d of depsT.items) {
          if (d.t !== 'tuple') continue;
          const depApp = atom(d.items[0]);
          if (!depApp) continue;
          const opts = keywords(d.items[2]);
          const requirement = str(d.items[1]);
          deps.push({ app: depApp, name: atom(opts.get('hex')) ?? depApp, ...(requirement ? { requirement } : {}), optional: atom(opts.get('optional')) === 'true' });
        }
      }
      out.push({ kind: 'hex', app, name, version, repo: str(rest[5]) ?? PUBLIC_HEX_REPO, deps });
    } else if (scm === 'git') {
      out.push({ kind: 'git', app, url: str(rest[0]) ?? '', ref: str(rest[1]) ?? '' });
    } else {
      out.push({ kind: 'other', app, scm: scm ?? 'unknown' });
    }
  }
  return out.sort((a, b) => cmp(a.app, b.app));
}

export interface MixDep {
  /** App name (first element of the dep tuple). */
  app: string;
  /** Hex package name: `hex: :other_name` or the app name. */
  name: string;
  /** Requirement as written ("~> 1.7"); empty for git/path/umbrella deps. */
  requirement: string;
  source: 'hex' | 'git' | 'path' | 'umbrella';
  /** `only:` environments, when restricted. */
  only?: string[];
  /** Not part of a production build: every `only:` environment is non-prod. */
  devOnly: boolean;
  override: boolean;
  optional: boolean;
  /** `organization:` or `repo:` other than hexpm: a private package. */
  privateRepo?: string;
}

/**
 * Mix environments that never ship: dev, test and their variants (`ce_dev`, `e2e_test`, `test_ci`). Any other
 * environment (`prod`, but also custom release envs such as plausible's `ce`) counts as production.
 */
const NON_PROD_ENV = /(^|_)(dev|test)($|_)/;

/**
 * The `deps` list of a mix.exs: `defp deps do [ ... ] end`, `defp deps, do: [...]`, or an inline `deps: [...]`
 * in `project/0`. Elements that are not literal dep tuples (`++ other_deps()`, conditionals) are ignored.
 */
/** A mix.exs has one deps list (two with an inline `deps:`); more starts than this are not worth reading. */
const MAX_DEPS_LISTS = 64;

export function parseMixExs(_manifestPath: string, content: string): MixDep[] {
  const starts: number[] = [];
  for (const re of [/\bdefp?\s+deps\s*(?:\(\s*\))?\s*(?:do\b|,\s*do:)/g, /(?:^|[\s,[(])deps:\s*\[/g]) {
    for (const m of content.matchAll(re)) starts.push(m.index! + m[0].length);
  }
  const deps = new Map<string, MixDep>();
  // One tokenization for the whole file (tokenizing the rest of the file once per `deps:` was quadratic). A list
  // that does not start on a token boundary of the whole file (inside a comment or string) is read from a slice, as
  // before; at most MAX_DEPS_LISTS lists are read.
  let whole: TermParser | null = null;
  try {
    whole = TermParser.of(content);
  } catch {
    whole = null; // e.g. an unterminated :"atom" before the list: tokenizing from the list itself may still work
  }
  const opens = [...new Set(starts.map((start) => (content[start - 1] === '[' ? start - 1 : content.indexOf('[', start))).filter((o) => o >= 0))].sort((a, b) => a - b);
  for (const open of opens.slice(0, MAX_DEPS_LISTS)) {
    let list: Term;
    try {
      whole?.seek(open);
      list = whole && whole.offset === open ? whole.value(true) : TermParser.of(content.slice(open)).value(true);
    } catch {
      continue; // not a literal list; best effort
    }
    if (list.t !== 'list') continue;
    for (const item of list.items) {
      const d = toMixDep(item);
      if (d && !deps.has(d.app)) deps.set(d.app, d);
    }
  }
  return [...deps.values()].sort((a, b) => cmp(a.app, b.app));
}

function toMixDep(item: Term): MixDep | null {
  if (item.t !== 'tuple') return null;
  const app = atom(item.items[0]);
  if (!app) return null;
  const requirement = str(item.items[1]) ?? '';
  // `{:dep, "~> 1.0", only: :test}` puts the options straight into the tuple (keyword sugar); `{:dep, [only: :test]}` is
  // an explicit list.
  const opts = new Map<string, Term>();
  for (const x of item.items.slice(1)) {
    if (x.t === 'kw' && !opts.has(x.key)) opts.set(x.key, x.value);
    else if (x.t === 'list') for (const [k, v] of keywords(x)) if (!opts.has(k)) opts.set(k, v);
  }
  const source: MixDep['source'] = opts.has('in_umbrella') ? 'umbrella'
    : opts.has('path') ? 'path'
      : opts.has('git') || opts.has('github') ? 'git'
        : 'hex';
  const onlyT = opts.get('only');
  const only = onlyT?.t === 'atom' ? [onlyT.v] : onlyT?.t === 'list' ? onlyT.items.map(atom).filter((x): x is string => !!x) : undefined;
  const org = str(opts.get('organization'));
  const repo = str(opts.get('repo'));
  const privateRepo = org ? `${PUBLIC_HEX_REPO}:${org}` : repo && repo !== PUBLIC_HEX_REPO ? repo : undefined;
  return {
    app,
    name: atom(opts.get('hex')) ?? app,
    requirement,
    source,
    ...(only ? { only } : {}),
    devOnly: only !== undefined && only.length > 0 && only.every((e) => NON_PROD_ENV.test(e)),
    override: atom(opts.get('override')) === 'true',
    optional: atom(opts.get('optional')) === 'true',
    ...(privateRepo ? { privateRepo } : {}),
  };
}

/**
 * contracts: ManifestDeclaration has no scope field yet (see the contract-change request in the WP-38 PR).
 * TODO(contract-change): move `scope` into ManifestDeclaration so reconcile can mark dev/test-only Hex deps.
 */
export interface HexManifestDeclaration extends ManifestDeclaration {
  scope?: 'runtime' | 'development';
}

/**
 * Declarations for a Mix project.
 *  - mix.lock is authoritative for versions; every lock-derived declaration carries the lockfile path
 *    (cdxgen gives Hex components no SrcFile, so this is where they are attributed).
 *  - mix.exs files (the project, or the apps of an umbrella sharing the lock) mark direct deps and dev/test scope.
 *  - git / path / other SCM entries never get `resolved` (they have no version) and private-repo packages never
 *    get one either (public advisories do not describe them): they are listed, never matched.
 * Output sorted by name, then manifest path.
 */
export function parseMixProject(
  lock: { path: string; content: string } | undefined,
  manifests: { path: string; content: string }[] = [],
): HexManifestDeclaration[] {
  const direct = new Map<string, MixDep & { manifestPath: string }>();
  for (const m of manifests) {
    for (const d of parseMixExs(m.path, m.content)) {
      const prev = direct.get(d.app);
      // A dep is runtime if any app of the umbrella needs it at runtime.
      if (!prev) direct.set(d.app, { ...d, manifestPath: m.path });
      else if (prev.devOnly && !d.devOnly) direct.set(d.app, { ...d, manifestPath: prev.manifestPath, requirement: prev.requirement || d.requirement });
    }
  }
  const out: HexManifestDeclaration[] = [];
  if (!lock) {
    for (const d of direct.values()) {
      if (d.source === 'umbrella' || d.source === 'path') continue;
      out.push({
        name: d.source === 'git' ? d.app : d.name,
        constraint: d.requirement,
        direct: true,
        manifestPath: d.manifestPath,
        scope: d.devOnly ? 'development' : 'runtime',
      });
    }
    return sortDecls(out);
  }
  const entries = parseMixLock(lock.path, lock.content);
  // Requirements other lock entries place on each package (for transitive constraints).
  const requiredBy = new Map<string, Set<string>>();
  for (const e of entries) {
    if (e.kind !== 'hex') continue;
    for (const d of e.deps) {
      if (!d.requirement) continue;
      const s = requiredBy.get(d.app) ?? new Set<string>();
      s.add(d.requirement);
      requiredBy.set(d.app, s);
    }
  }
  for (const e of entries) {
    const dd = direct.get(e.app);
    const scope = dd ? (dd.devOnly ? 'development' : 'runtime') : undefined;
    if (e.kind !== 'hex') {
      out.push({ name: e.app, constraint: e.kind === 'git' ? `git ${e.url}#${e.ref}` : e.scm, direct: !!dd, manifestPath: lock.path, ...(scope ? { scope } : {}) });
      continue;
    }
    const publicPkg = e.repo === PUBLIC_HEX_REPO && !dd?.privateRepo;
    const reqs = [...(requiredBy.get(e.app) ?? [])].sort();
    const constraint = dd?.requirement || (reqs.length === 1 ? reqs[0]! : `== ${e.version}`);
    out.push({
      name: e.name,
      constraint: publicPkg ? constraint : `${constraint} (${e.repo})`,
      ...(publicPkg ? { resolved: e.version } : {}),
      direct: !!dd,
      manifestPath: lock.path,
      ...(scope ? { scope } : {}),
    });
  }
  return sortDecls(out);
}

/** Human-readable coverage gaps for a mix.lock: dependencies that can never be version-matched. */
export function mixLockCoverageGaps(lockPath: string, content: string): string[] {
  const entries = parseMixLock(lockPath, content);
  const git = entries.filter((e) => e.kind === 'git').map((e) => e.app);
  const other = entries.filter((e) => e.kind === 'other').map((e) => e.app);
  const priv = entries.filter((e) => e.kind === 'hex' && e.repo !== PUBLIC_HEX_REPO).map((e) => e.app);
  const gaps: string[] = [];
  if (git.length) gaps.push(`${lockPath}: ${git.length} Hex git dependencies have no version and were not checked (${listNames(git)})`);
  if (other.length) gaps.push(`${lockPath}: ${other.length} Hex dependencies from an unsupported source were not checked (${listNames(other)})`);
  if (priv.length) gaps.push(`${lockPath}: ${priv.length} private Hex packages are not covered by public advisories (${listNames(priv)})`);
  return gaps;
}

/**
 * EcosystemAdapter.parseManifest for Hex:
 *  - `mix.exs` + lockfile `mix.lock`: the full project (see parseMixProject);
 *  - `mix.lock` alone: every package, all transitive (a lock does not say what is direct);
 *  - `mix.exs` alone: direct deps with their requirements, no resolved versions.
 */
export function parseHexManifest(manifestPath: string, content: string, lockfile?: { path: string; content: string }): HexManifestDeclaration[] {
  const file = basename(manifestPath);
  if (file === 'mix.lock') return parseMixProject({ path: manifestPath, content });
  if (file === 'mix.exs') return parseMixProject(lockfile, [{ path: manifestPath, content }]);
  throw new ManifestParseError(manifestPath, 'not a Mix manifest (expected mix.exs or mix.lock)');
}

function sortDecls(d: HexManifestDeclaration[]): HexManifestDeclaration[] {
  return d.sort((a, b) => cmp(a.name, b.name) || cmp(a.manifestPath, b.manifestPath) || cmp(a.resolved ?? '', b.resolved ?? ''));
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
