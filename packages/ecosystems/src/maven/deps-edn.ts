import type { GradleDependency } from './gradle-build.js';
import { depsDevRequirements, type MavenGraphDeps, type MavenGraphResult, type ResolvedMavenPackage } from './resolve.js';
import { CLOJARS, publicRepositoryUrl, redactUrl, resolveDeclaredJvm, type RepositoryFallback, type SbtProjectResolverDeps, type SbtResolvedPackage } from './sbt.js';

/**
 * Static Clojure inventory. tools.deps `deps.edn` is data (EDN), read with a minimal reader that never evaluates
 * anything (`#=` read-eval is rejected). Leiningen `project.clj` is code (`defproject` with `~` unquote); its vectors
 * are read the same way and any coordinate that needs evaluation becomes a gap. Never runs `clojure`, `clj` or `lein`
 * (dogfood metabase: cdxgen runs `clojure -Stree` / `lein deps`, and its static fallback dropped 78 of 162 coordinates).
 *
 * Coordinates become Maven `groupId:artifactId` (lib `a` = `a/a`, `g/a$classifier` -> `g:a`). Artifacts not on Maven
 * Central are read from Clojars (tools.deps / Leiningen default) or a declared PUBLIC `:mvn/repos` entry, and carry that
 * repository (purl `pkg:maven/...?repository_url=...`, never `pkg:clojars`).
 */

// ---------------------------------------------------------------- EDN reader

export type Edn =
  | { t: 'nil' }
  | { t: 'bool'; v: boolean }
  | { t: 'num'; v: string }
  | { t: 'str'; v: string }
  | { t: 'char'; v: string }
  | { t: 'kw'; v: string }
  | { t: 'sym'; v: string }
  | { t: 'list'; items: Edn[] }
  | { t: 'vec'; items: Edn[] }
  | { t: 'set'; items: Edn[] }
  | { t: 'map'; entries: [Edn, Edn][] }
  | { t: 'tagged'; tag: string; value: Edn }
  | { t: 'regex'; v: string }
  /** `~x` / `~@x` (Leiningen unquote: evaluated code). */
  | { t: 'unquote'; value: Edn };

export class EdnError extends Error {
  constructor(message: string, readonly offset: number) { super(`${message} at offset ${offset}`); this.name = 'EdnError'; }
}

const DELIM = /[\s,;()[\]{}"^`~@\\]/;

/** Reads every top-level form of an EDN / Clojure data text. Throws EdnError on malformed input or `#=`. */
export function readEdnAll(text: string): Edn[] {
  let i = 0;
  const n = text.length;
  const skipWs = () => {
    while (i < n) {
      const c = text[i]!;
      if (c === ';') { while (i < n && text[i] !== '\n') i++; continue; }
      if (/[\s,]/.test(c)) { i++; continue; }
      break;
    }
  };
  const token = () => { const s = i; while (i < n && !DELIM.test(text[i]!)) i++; return text.slice(s, i); };
  const readSeq = (close: string): Edn[] => {
    const out: Edn[] = [];
    for (;;) {
      skipWs();
      if (i >= n) throw new EdnError(`unterminated collection, expected ${close}`, i);
      if (text[i] === close) { i++; return out; }
      const f = read();
      if (f !== undefined) out.push(f);
    }
  };
  const pairs = (items: Edn[], at: number): [Edn, Edn][] => {
    if (items.length % 2) throw new EdnError('map with an odd number of forms', at);
    const out: [Edn, Edn][] = [];
    for (let k = 0; k < items.length; k += 2) out.push([items[k]!, items[k + 1]!]);
    return out;
  };
  // Returns undefined for forms that read as nothing (#_ discard at the end of a collection).
  const read = (): Edn | undefined => {
    skipWs();
    if (i >= n) throw new EdnError('unexpected end of input', i);
    const start = i;
    const c = text[i]!;
    if (c === '(') { i++; return { t: 'list', items: readSeq(')') }; }
    if (c === '[') { i++; return { t: 'vec', items: readSeq(']') }; }
    if (c === '{') { i++; return { t: 'map', entries: pairs(readSeq('}'), start) }; }
    if (c === ')' || c === ']' || c === '}') throw new EdnError(`unexpected ${c}`, i);
    if (c === '"') { i++; return { t: 'str', v: readString() }; }
    if (c === '\\') {
      i++;
      const tk = text[i] !== undefined && DELIM.test(text[i]!) ? text[i++]! : token();
      return { t: 'char', v: tk };
    }
    if (c === '^') { i++; readReal(); return readReal(); } // metadata: read and drop, then the annotated form
    if (c === '\'' || c === '@' || c === '`') { i++; return readReal(); }
    if (c === '~') { i++; if (text[i] === '@') i++; return { t: 'unquote', value: readReal() }; }
    if (c === '#') {
      const d = text[i + 1];
      if (d === '_') { i += 2; readReal(); return undefined; }
      if (d === '{') { i += 2; return { t: 'set', items: readSeq('}') }; }
      if (d === '"') { i += 2; return { t: 'regex', v: readString() }; }
      if (d === '=') throw new EdnError('read-eval (#=) is not allowed', i);
      if (d === '\'' ) { i += 2; return readReal(); }
      if (d === '(') { i += 1; return readReal(); } // anonymous fn #(...): read as a list
      if (d === '?') { i += 2; if (text[i] === '@') i++; return readReal(); } // reader conditional: keep the list
      if (d === ':') {
        // namespaced map #:ns{:a 1} -> keys qualified with ns
        i += 2;
        const ns = token();
        skipWs();
        const m = readReal();
        if (m.t !== 'map') throw new EdnError('namespaced map without a map', start);
        return { t: 'map', entries: m.entries.map(([k, v]) => [k.t === 'kw' && !k.v.includes('/') ? { t: 'kw', v: `${ns}/${k.v}` } : k, v]) };
      }
      i++;
      const tag = token();
      return { t: 'tagged', tag, value: readReal() };
    }
    const tk = token();
    if (!tk) throw new EdnError(`unexpected ${c}`, i);
    if (tk === 'nil') return { t: 'nil' };
    if (tk === 'true' || tk === 'false') return { t: 'bool', v: tk === 'true' };
    if (tk.startsWith(':')) return { t: 'kw', v: tk.replace(/^::?/, '') };
    if (/^[+-]?\d/.test(tk)) return { t: 'num', v: tk };
    return { t: 'sym', v: tk };
  };
  const readReal = (): Edn => {
    for (;;) {
      const f = read();
      if (f !== undefined) return f;
    }
  };
  const readString = (): string => {
    let s = '';
    while (i < n && text[i] !== '"') {
      if (text[i] === '\\' && i + 1 < n) {
        const e = text[i + 1]!;
        s += e === 'n' ? '\n' : e === 't' ? '\t' : e === 'r' ? '\r' : e;
        i += 2;
        continue;
      }
      s += text[i]; i++;
    }
    if (i >= n) throw new EdnError('unterminated string', i);
    i++;
    return s;
  };
  const out: Edn[] = [];
  for (;;) {
    skipWs();
    if (i >= n) return out;
    const f = read();
    if (f !== undefined) out.push(f);
  }
}

export function readEdn(text: string): Edn {
  const all = readEdnAll(text);
  if (all.length !== 1) throw new EdnError(`expected one form, found ${all.length}`, 0);
  return all[0]!;
}

const get = (m: Edn | undefined, key: string): Edn | undefined =>
  m?.t === 'map' ? m.entries.find(([k]) => k.t === 'kw' && k.v === key)?.[1] : undefined;
const str = (e: Edn | undefined): string | undefined => (e?.t === 'str' ? e.v : undefined);
const items = (e: Edn | undefined): Edn[] => (e && (e.t === 'vec' || e.t === 'list' || e.t === 'set') ? e.items : []);

// ---------------------------------------------------------------- model

export type ClojureScope = 'runtime' | 'development' | 'build';

export interface ClojureCoordinate {
  /** Maven groupId:artifactId. */
  name: string;
  version?: string;
  exclusions: [string, string | undefined][];
  /** `:extension "pom"`: a POM aggregator; its dependencies are used, no jar of its own. */
  pom?: boolean;
  /** `:local/root` directory (relative to the declaring file's directory). */
  localRoot?: string;
  /** Git dependency (`:git/url` / `:git/sha` / `:git/tag`); not resolved. */
  git?: boolean;
}

export interface ClojureConfiguration {
  /** "default" for root :deps / :dependencies, else the alias or profile name (":test", ":build"). */
  name: string;
  scope: ClojureScope;
  deps: ClojureCoordinate[];
  /** :override-deps / :managed-dependencies with force semantics. */
  overrides: ClojureCoordinate[];
  /** :default-deps: versions for deps that have none. */
  defaults: ClojureCoordinate[];
}

export interface ClojureProjectModel {
  kind: 'deps.edn' | 'project.clj';
  configurations: ClojureConfiguration[];
  /** Declared repositories besides Central and Clojars (unfiltered; check with publicRepositoryUrl). */
  repositories: { name: string; url: string }[];
  gaps: string[];
}

/** Maven coordinates of a Clojure lib symbol: `g/a` -> g:a, `a` -> a:a, `g/a$classifier` -> g:a. */
export function clojureLibName(lib: string): string {
  const base = lib.replace(/\$.*$/, '');
  const slash = base.indexOf('/');
  return slash < 0 ? `${base}:${base}` : `${base.slice(0, slash)}:${base.slice(slash + 1)}`;
}

/** Scope of an alias / profile: :build -> build, :test/:dev (and anything else) -> development unless production. */
export function configurationScopeOf(name: string, productionAliases: readonly string[] = []): ClojureScope {
  const bare = name.replace(/^:/, '');
  if (bare === 'default' || productionAliases.map((a) => a.replace(/^:/, '')).includes(bare)) return 'runtime';
  if (/(^|[-_./])build($|[-_./])/.test(bare) || bare === 'uberjar-build') return 'build';
  return 'development';
}

function exclusionsOf(e: Edn | undefined): [string, string | undefined][] {
  return items(e).flatMap((x): [string, string | undefined][] => {
    const sym = x.t === 'sym' ? x.v : x.t === 'vec' && x.items[0]?.t === 'sym' ? x.items[0].v : undefined;
    if (!sym) return [];
    const [g, a] = clojureLibName(sym).split(':') as [string, string];
    return [[g, a]];
  });
}

function depsEdnCoordinates(m: Edn | undefined, where: string, gaps: string[]): ClojureCoordinate[] {
  if (!m || m.t !== 'map') return [];
  const out: ClojureCoordinate[] = [];
  for (const [k, v] of m.entries) {
    if (k.t !== 'sym') { gaps.push(`${where}: a dependency key is not a library symbol`); continue; }
    const name = clojureLibName(k.v);
    const c: ClojureCoordinate = { name, exclusions: exclusionsOf(get(v, 'exclusions')) };
    const version = str(get(v, 'mvn/version'));
    const local = str(get(v, 'local/root'));
    if (version) c.version = version;
    else if (local !== undefined) c.localRoot = local;
    else if (get(v, 'git/url') || get(v, 'git/sha') || get(v, 'sha') || get(v, 'git/tag') || get(v, 'tag')) c.git = true;
    else if (v.t !== 'nil' && v.t !== 'map') { gaps.push(`${where}: ${name} has an unreadable coordinate`); continue; }
    if (str(get(v, 'extension')) === 'pom') c.pom = true;
    out.push(c);
  }
  return out;
}

/** Reads a tools.deps deps.edn: :deps, :aliases (:extra-deps, :override-deps, :default-deps, :replace-deps, :deps), :mvn/repos. */
export function parseDepsEdn(relPath: string, content: string, productionAliases: readonly string[] = []): ClojureProjectModel {
  const gaps: string[] = [];
  let root: Edn;
  try { root = readEdn(content); } catch (e) {
    return { kind: 'deps.edn', configurations: [], repositories: [], gaps: [`${relPath}: not readable as EDN (${e instanceof Error ? e.message : 'error'})`] };
  }
  if (root.t !== 'map') return { kind: 'deps.edn', configurations: [], repositories: [], gaps: [`${relPath}: top-level form is not a map`] };
  const configurations: ClojureConfiguration[] = [{ name: 'default', scope: 'runtime', deps: depsEdnCoordinates(get(root, 'deps'), relPath, gaps), overrides: [], defaults: [] }];
  const aliases = get(root, 'aliases');
  if (aliases?.t === 'map') {
    for (const [k, v] of aliases.entries) {
      if (k.t !== 'kw' || v.t !== 'map') continue;
      const name = `:${k.v}`;
      const where = `${relPath} alias ${name}`;
      const deps = [...depsEdnCoordinates(get(v, 'extra-deps'), where, gaps), ...depsEdnCoordinates(get(v, 'replace-deps'), where, gaps), ...depsEdnCoordinates(get(v, 'deps'), where, gaps)];
      const overrides = depsEdnCoordinates(get(v, 'override-deps'), where, gaps);
      const defaults = depsEdnCoordinates(get(v, 'default-deps'), where, gaps);
      if (deps.length || overrides.length || defaults.length) configurations.push({ name, scope: configurationScopeOf(name, productionAliases), deps, overrides, defaults });
    }
  }
  const repositories: { name: string; url: string }[] = [];
  const repos = get(root, 'mvn/repos');
  if (repos?.t === 'map') {
    for (const [k, v] of repos.entries) {
      const url = str(get(v, 'url'));
      if (k.t === 'str' && url) repositories.push({ name: k.v, url });
    }
  }
  return { kind: 'deps.edn', configurations, repositories, gaps: [...new Set(gaps)].sort() };
}

function leinCoordinates(vec: Edn | undefined, where: string, gaps: string[]): { coord: ClojureCoordinate; scope?: string }[] {
  if (vec?.t === 'unquote') { gaps.push(`${where}: computed with ~ (code); not read`); return []; }
  const out: { coord: ClojureCoordinate; scope?: string }[] = [];
  for (const d of items(vec)) {
    if (d.t === 'unquote') { gaps.push(`${where}: a dependency is computed with ~ (code); not read`); continue; }
    if (d.t !== 'vec' || d.items[0]?.t !== 'sym') { gaps.push(`${where}: unreadable dependency entry`); continue; }
    const name = clojureLibName(d.items[0].v);
    const v = d.items[1];
    const opts = new Map<string, Edn>();
    for (let k = 2; k + 1 < d.items.length; k += 2) { const key = d.items[k]!; if (key.t === 'kw') opts.set(key.v, d.items[k + 1]!); }
    const c: ClojureCoordinate = { name, exclusions: exclusionsOf(opts.get('exclusions')) };
    if (v?.t === 'str') c.version = v.v;
    else if (v?.t === 'unquote') gaps.push(`${where}: ${name} version is computed with ~ (code); not read`);
    else if (v !== undefined && v.t !== 'nil') gaps.push(`${where}: ${name} has an unreadable version`);
    if (str(opts.get('extension')) === 'pom') c.pom = true;
    const scope = str(opts.get('scope'));
    out.push({ coord: c, ...(scope ? { scope } : {}) });
  }
  return out;
}

/**
 * Reads a Leiningen project.clj WITHOUT evaluating it: the `(defproject name "version" & options)` form's
 * :dependencies, :managed-dependencies, :profiles {name {:dependencies [...]}} and :repositories. `~` (unquote) and
 * `#=` are code: those entries become gaps.
 */
export function parseProjectClj(relPath: string, content: string, productionAliases: readonly string[] = []): ClojureProjectModel {
  const gaps: string[] = [];
  let forms: Edn[];
  try { forms = readEdnAll(content); } catch (e) {
    return { kind: 'project.clj', configurations: [], repositories: [], gaps: [`${relPath}: not readable without evaluation (${e instanceof Error ? e.message : 'error'})`] };
  }
  const def = forms.find((f) => f.t === 'list' && f.items[0]?.t === 'sym' && f.items[0].v === 'defproject');
  if (!def || def.t !== 'list') return { kind: 'project.clj', configurations: [], repositories: [], gaps: [`${relPath}: no defproject form`] };
  const opts = new Map<string, Edn>();
  for (let k = 3; k + 1 < def.items.length; k += 2) { const key = def.items[k]!; if (key.t === 'kw') opts.set(key.v, def.items[k + 1]!); }
  const asMap = (e: Edn | undefined) => (e?.t === 'map' ? e : undefined);
  const configurations: ClojureConfiguration[] = [];
  const managed = leinCoordinates(opts.get('managed-dependencies'), relPath, gaps).map((x) => x.coord).filter((c) => c.version);
  const root: ClojureConfiguration = { name: 'default', scope: 'runtime', deps: [], overrides: [], defaults: managed };
  const test: ClojureConfiguration = { name: ':test', scope: 'development', deps: [], overrides: [], defaults: [] };
  for (const { coord, scope } of leinCoordinates(opts.get('dependencies'), relPath, gaps)) {
    (scope && /^(test|provided)$/.test(scope) ? test : root).deps.push(coord);
  }
  configurations.push(root);
  if (test.deps.length) configurations.push(test);
  const profiles = asMap(opts.get('profiles'));
  for (const [k, v] of profiles?.entries ?? []) {
    if (k.t !== 'kw') continue;
    const name = `:${k.v}`;
    if (v.t === 'unquote') { gaps.push(`${relPath} profile ${name}: computed with ~ (code); not read`); continue; }
    const deps = leinCoordinates(get(v, 'dependencies'), `${relPath} profile ${name}`, gaps).map((x) => x.coord);
    // :uberjar profile deps ship in the uberjar; :provided is supplied by the runtime environment.
    const scope = k.v === 'uberjar' ? 'runtime' : configurationScopeOf(name, productionAliases);
    if (deps.length) configurations.push({ name, scope, deps, overrides: [], defaults: [] });
  }
  const repositories: { name: string; url: string }[] = [];
  const repos = opts.get('repositories');
  const repoEntries: [Edn, Edn][] = repos?.t === 'map' ? repos.entries : items(repos).flatMap((r): [Edn, Edn][] => (r.t === 'vec' && r.items.length >= 2 ? [[r.items[0]!, r.items[1]!]] : []));
  for (const [k, v] of repoEntries) {
    const url = v.t === 'str' ? v.v : str(get(v, 'url'));
    if (k.t === 'str' && url) repositories.push({ name: k.v, url });
  }
  return { kind: 'project.clj', configurations, repositories, gaps: [...new Set(gaps)].sort() };
}

// ---------------------------------------------------------------- tools.deps expansion

type Excl = [string, string | undefined][];
const excluded = (name: string, ex: Excl) => {
  const [g, a] = name.split(':');
  return ex.some(([eg, ea]) => (eg === '*' || eg === g) && (ea === undefined || ea === a));
};

/**
 * tools.deps version selection WITHOUT running the Clojure CLI, over per-artifact requirements (deps.dev, or POMs from
 * Clojars / declared public repositories through the fallback client):
 *   - top-level deps are pinned: they win even when older (metabase pins honeysql/jackson/netty for security);
 *     `forced` (:override-deps) pins too;
 *   - otherwise the NEWEST version of a lib among the occurrences reachable from selected parents wins;
 *   - children of a version that lost are orphaned and dropped (iterated to a fixpoint);
 *   - exclusions apply to the subtree below the dependency declaring them; like tools.deps, a lib is expanded once,
 *     with the exclusions of the first path that reaches it (breadth-first, declaration order).
 * Requirements already drop test/provided/optional/system dependencies (depsDevRequirements).
 */
export async function resolveToolsDeps(declared: GradleDependency[], forced: ReadonlyMap<string, string>, deps: MavenGraphDeps): Promise<MavenGraphResult> {
  const gaps: string[] = [];
  const requirements = depsDevRequirements(deps, gaps);
  const reqs = async (name: string, version: string) => {
    try { return await requirements(name, version); } catch (e) {
      gaps.push(`transitive dependencies of ${name}@${version} unknown (${e instanceof Error ? e.message : 'error'})`);
      return [];
    }
  };
  const tops = new Map<string, GradleDependency & { version: string }>();
  for (const d of declared) {
    if (d.kind !== 'dependency') continue;
    if (!d.version) { gaps.push(`${d.name} has no version`); continue; }
    if (/^(RELEASE|LATEST)$/.test(d.version)) { gaps.push(`${d.name} uses the floating version ${d.version}; not resolved`); continue; }
    if (!tops.has(d.name)) tops.set(d.name, { ...d, version: d.version });
  }
  const pinned = new Map<string, string>([...[...tops].map(([n, d]): [string, string] => [n, d.version]), ...forced]);
  let selected = new Map(pinned);
  interface Reached { version: string; tops: Set<string>; runtime: boolean }
  let reached = new Map<string, Reached>();
  const MAX_DEPTH = 24;
  for (let round = 0; round < 8; round++) {
    // BFS over the currently selected versions; record every occurrence version per lib.
    const occ = new Map<string, string[]>();
    reached = new Map();
    const visited = new Set<string>();
    let level = [...tops.values()].map((t) => ({ name: t.name, top: t.name, excl: t.excludes as Excl, runtime: t.scope === 'runtime' }));
    for (let depth = 0; level.length && depth <= MAX_DEPTH; depth++) {
      const next: typeof level = [];
      const work = level.filter((n) => {
        const version = selected.get(n.name)!;
        const r = reached.get(n.name) ?? { version, tops: new Set<string>(), runtime: false };
        r.tops.add(n.top); r.runtime ||= n.runtime;
        reached.set(n.name, r);
        // tools.deps expands each lib once, with the exclusions of the first path (breadth-first, declaration order).
        const key = `${n.name}|${n.runtime}`;
        if (visited.has(key)) return false;
        visited.add(key);
        return true;
      });
      const all = await Promise.all(work.map((n) => reqs(n.name, selected.get(n.name)!)));
      work.forEach((n, i) => {
        for (const r of all[i]!) {
          if (excluded(r.name, n.excl) || r.name === n.name) continue;
          occ.set(r.name, [...(occ.get(r.name) ?? []), r.version]);
          if (!selected.has(r.name)) selected.set(r.name, r.version);
          next.push({ name: r.name, top: n.top, excl: [...n.excl, ...r.exclusions], runtime: n.runtime });
        }
      });
      level = next;
    }
    if (level.length) gaps.push(`dependency tree deeper than ${MAX_DEPTH} levels was truncated`);
    // Newest reachable occurrence wins unless pinned; unreached libs fall out (orphans).
    const nextSel = new Map(pinned);
    for (const [name, vs] of occ) {
      if (pinned.has(name)) continue;
      nextSel.set(name, vs.reduce((a, b) => (deps.compare(b, a) > 0 ? b : a)));
    }
    const same = [...reached.keys()].every((n) => nextSel.get(n) === selected.get(n));
    selected = nextSel;
    if (same) break;
  }
  const packages: ResolvedMavenPackage[] = [...reached].map(([name, r]) => ({
    name, version: selected.get(name) ?? r.version, direct: tops.has(name),
    scope: r.runtime ? 'runtime' : 'development',
    via: [...r.tops].filter((t) => t !== name).sort(),
  }));
  packages.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  // Gaps about versions that lost selection (orphans of an earlier round) do not describe the result.
  const final = new Set(packages.map((p) => `${p.name}@${p.version}`));
  const relevant = (g: string) => {
    const m = /^(?:transitive dependencies of )?(\S+@\S+?):? /.exec(g);
    return !m || final.has(m[1]!);
  };
  return { packages, gaps: [...new Set(gaps)].filter(relevant).sort() };
}

// ---------------------------------------------------------------- resolver

export interface ClojureResolvedPackage extends Omit<SbtResolvedPackage, 'scope'> {
  scope: ClojureScope;
}

export interface ClojureProjectResolverDeps extends SbtProjectResolverDeps {
  /** Aliases / profiles whose dependencies ship with the product (e.g. [":ee", ":drivers"]). Default none. */
  productionAliases?: string[];
}

export interface ClojureProjectResolver {
  /**
   * Every deps.edn / project.clj of a checkout (repo-relative). Each file is resolved standalone as its own manifest
   * (dogfood metabase: drivers ship as separate jars); `:local/root` deps on a file in the set are not re-resolved.
   */
  resolveClojure(files: { relPath: string; content: string }[]): Promise<{ packages: ClojureResolvedPackage[]; gaps: string[] }>;
}

const dirOf = (rel: string) => (rel.includes('/') ? rel.slice(0, rel.lastIndexOf('/')) : '');
function joinRel(dir: string, rel: string): string | undefined {
  const out: string[] = dir ? dir.split('/') : [];
  for (const seg of rel.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') { if (!out.length) return undefined; out.pop(); } else out.push(seg);
  }
  return out.join('/');
}

/**
 * Static Clojure resolution. Per file: the runtime basis (root deps + production aliases) and, separately, the
 * other aliases/profiles; both through resolveMavenGraph with tools.deps semantics on top: top-level deps are pinned
 * (they win even when older; metabase relies on that for security pins) and :override-deps force.
 */
export function createClojureProjectResolver(deps: ClojureProjectResolverDeps): ClojureProjectResolver {
  return {
    async resolveClojure(files) {
      const fallbacks = new Map<string, RepositoryFallback>();
      const gaps: string[] = [];
      const packages: ClojureResolvedPackage[] = [];
      const paths = new Set(files.map((f) => f.relPath));
      for (const f of [...files].sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0))) {
        const isLein = /(^|\/)project\.clj$/.test(f.relPath);
        const model = isLein ? parseProjectClj(f.relPath, f.content, deps.productionAliases) : parseDepsEdn(f.relPath, f.content, deps.productionAliases);
        gaps.push(...model.gaps);
        const repositories = [CLOJARS];
        for (const r of model.repositories) {
          const u = publicRepositoryUrl(r.url, deps.extraPublicRepositoryHosts);
          if (u) repositories.push(u);
          else gaps.push(`${f.relPath}: repository "${r.name}" (${redactUrl(r.url)}) is not a known public repository; artifacts only published there are not resolved`);
        }
        const runtime = model.configurations.filter((c) => c.scope === 'runtime');
        const other = model.configurations.filter((c) => c.scope !== 'runtime');
        const toDeclared = (cs: ClojureConfiguration[]) => {
          const declared: (GradleDependency & { manifestPath: string })[] = [];
          const forced = new Map<string, string>();
          const pomOnly = new Set<string>();
          const defaults = new Map<string, string>();
          for (const c of cs) for (const d of c.defaults) if (d.version && !defaults.has(d.name)) defaults.set(d.name, d.version);
          for (const c of cs) {
            for (const d of c.deps) {
              if (d.git) { gaps.push(`${f.relPath}${c.name === 'default' ? '' : ` alias ${c.name}`}: git dependency ${d.name} is not resolved`); continue; }
              if (d.localRoot !== undefined) {
                const target = joinRel(dirOf(f.relPath), d.localRoot);
                const dep = target === undefined ? undefined : [`${target}/deps.edn`, `${target}/project.clj`].find((p) => paths.has(p));
                if (!dep) gaps.push(`${f.relPath}: :local/root ${d.localRoot} is outside the scanned files; its dependencies are not resolved`);
                continue; // resolved as its own manifest
              }
              const version = d.version ?? defaults.get(d.name);
              if (!version) { gaps.push(`${f.relPath}: ${d.name} has no version`); continue; }
              if (d.pom) pomOnly.add(d.name);
              declared.push({
                name: d.name, version, configuration: c.name, kind: 'dependency', excludes: d.exclusions,
                scope: c.scope === 'runtime' ? 'runtime' : 'development', source: 'inline', manifestPath: f.relPath,
              });
              if (!forced.has(d.name)) forced.set(d.name, version); // top-level deps are pinned (tools.deps)
            }
            for (const o of c.overrides) if (o.version) forced.set(o.name, o.version);
          }
          return { declared, forced, pomOnly };
        };
        const scopeOfConfig = new Map(model.configurations.map((c) => [c.name, c.scope]));
        const seen = new Set<string>();
        for (const group of [runtime, other]) {
          const { declared, forced, pomOnly } = toDeclared(group);
          if (!declared.length) continue;
          const res = await resolveDeclaredJvm(declared, forced, repositories, deps, fallbacks, (d, g) => resolveToolsDeps(d, forced, g));
          gaps.push(...res.gaps.map((g) => `${f.relPath}: ${g}`));
          for (const p of res.packages) {
            if (pomOnly.has(p.name) && p.direct) continue;
            if (seen.has(p.name)) continue; // runtime wins over aliases
            seen.add(p.name);
            const { configuration, scope: _graphScope, ...rest } = p;
            void _graphScope;
            const config = configuration ?? 'default';
            const scope: ClojureScope = group === runtime ? 'runtime' : scopeOfConfig.get(config) ?? 'development';
            packages.push({ ...rest, scope, ...(config !== 'default' ? { configuration: config } : {}) });
          }
        }
      }
      packages.sort((a, b) => (a.manifestPath < b.manifestPath ? -1 : a.manifestPath > b.manifestPath ? 1 : a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      return { packages, gaps: [...new Set(gaps)].sort() };
    },
  };
}
