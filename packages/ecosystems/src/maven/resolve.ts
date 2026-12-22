import type { HttpClient, Logger } from '@cvecatcher/contracts';
import { isMavenPlaceholder, MAVEN_CENTRAL, mavenHardVersion, mavenMetadataPath, parseMavenMetadata, parsePom } from './adapter.js';
import type { GradleDependency } from './gradle-build.js';
import { EffectivePomBuilder, readRawPom, repositoryPomSource, type PomSource, type RawPom } from './pom-model.js';
import { bodyText } from './upgrade.js';

/**
 * Transitive Maven resolution WITHOUT running the build, for Gradle projects that have no gradle.lockfile (without
 * this, a Gradle project scanned with --no-install-deps came out empty).
 *
 * Per direct dependency, deps.dev returns the dependency graph Maven resolution produces for that artifact. We then
 * apply what Gradle does on top: exclusions prune subtrees, the HIGHEST version of a module wins across the graph,
 * dependency constraints and platforms (BOMs) participate in that choice (they raise, never add), and a BOM supplies
 * the version of a declared dependency that has none.
 *
 * Known approximations (reported with the result): Maven "nearest wins" inside each artifact's graph vs Gradle
 * "highest wins" across it; test/provided/optional scopes inside dependency POMs are deps.dev's call; dependency
 * substitution, capabilities and resolution strategies in the build are not seen.
 *
 * Privacy: only public package coordinates (group:artifact:version) are sent to deps.dev / Maven Central, the same
 * kind of data Watch already sends to registries. Enabled explicitly by the caller.
 */
export interface MavenGraphDeps {
  http: HttpClient;
  /** Maven version order (VersionScheme.compare of the maven scheme). */
  compare(a: string, b: string): number;
  logger?: Logger;
  depsDevBase?: string;
  mavenRepo?: string;
  concurrency?: number;
  timeoutMs?: number;
}

export interface ResolvedMavenPackage {
  name: string;
  version: string;
  direct: boolean;
  scope: 'runtime' | 'development';
  /** Direct dependencies that pull this package in (sorted), for explanations and parent-bump remediation. */
  via: string[];
  /**
   * WP-122 (AssetLocation.introducedBy): for a transitive package, the chain Maven mediation selected it through, from
   * the direct dependency down to its parent ("group:artifact@version"). Only resolveMavenTree sets it.
   */
  introducedBy?: string[][];
}

export interface MavenGraphResult {
  packages: ResolvedMavenPackage[];
  /** Human-readable gaps (no version, deps.dev failure, ...). Never silently dropped. */
  gaps: string[];
}

interface DepsDevGraph {
  nodes?: { versionKey?: { name?: string; version?: string }; relation?: string }[];
  edges?: { fromNode?: number; toNode?: number }[];
}

// ---------------------------------------------------------------- version ranges
/** One interval of a Maven version range; an absent bound is unbounded. */
export interface MavenRangeInterval {
  lower?: { version: string; inclusive: boolean };
  upper?: { version: string; inclusive: boolean };
}

/**
 * Maven version range syntax: "[1.0]" (exactly), "[1.0,2.0)", "(,1.0]", "[1.2,)", unions "(,1.0],[1.2,)".
 * Returns undefined when `spec` is not a range (a plain version is a soft requirement, not a range) or is malformed.
 */
export function parseMavenRange(spec: string): MavenRangeInterval[] | undefined {
  const s = spec.replace(/\s+/g, '');
  if (!/^[[(]/.test(s)) return undefined;
  const out: MavenRangeInterval[] = [];
  const re = /([[(])([^[\]()]*)([\])])(,|$)/y;
  let pos = 0;
  while (pos < s.length) {
    re.lastIndex = pos;
    const m = re.exec(s);
    if (!m) return undefined;
    pos = re.lastIndex;
    const [, open, body, close, sep] = m as unknown as [string, string, string, string, string];
    if (sep === ',' && pos >= s.length) return undefined; // trailing comma
    const parts = body.split(',');
    if (parts.length === 1) {
      if (open !== '[' || close !== ']' || !parts[0]) return undefined;
      out.push({ lower: { version: parts[0], inclusive: true }, upper: { version: parts[0], inclusive: true } });
    } else if (parts.length === 2) {
      const [lo, hi] = parts as [string, string];
      out.push({
        ...(lo ? { lower: { version: lo, inclusive: open === '[' } } : {}),
        ...(hi ? { upper: { version: hi, inclusive: close === ']' } } : {}),
      });
    } else return undefined;
  }
  return out.length ? out : undefined;
}

/** True when `version` lies in any interval. `compare` may throw on versions outside the scheme: never in range then. */
export function inMavenRange(version: string, intervals: readonly MavenRangeInterval[], compare: (a: string, b: string) => number): boolean {
  try {
    return intervals.some((r) => {
      if (r.lower) { const c = compare(version, r.lower.version); if (c < 0 || (c === 0 && !r.lower.inclusive)) return false; }
      if (r.upper) { const c = compare(version, r.upper.version); if (c > 0 || (c === 0 && !r.upper.inclusive)) return false; }
      return true;
    });
  } catch {
    return false;
  }
}

/** Normalises a version string before it reaches `compare` or a URL; undefined = not resolvable (a gap was recorded). */
export type MavenVersionNormaliser = (name: string, version: string) => Promise<string | undefined>;

/**
 * Dogfood round 2 (immich): deps.dev returns AndroidX sibling pins as "[2.6.2]"; passing that raw string to the Maven
 * scheme's compare threw and dropped the whole Gradle build (142 components). This normaliser:
 *   - "[x]" (hard requirement) -> "x";
 *   - a real range ("[1.0,2.0)", "(,1.0],[1.2,)") -> the HIGHEST non-SNAPSHOT version published on the repository
 *     (maven-metadata.xml) inside the range, which is what Maven and Gradle pick; no match or no metadata -> a gap;
 *   - anything else unchanged; "${...}" -> undefined.
 * Version listings are cached per artifact for the run.
 */
export function mavenVersionNormaliser(deps: MavenGraphDeps, gaps: string[], listings = new Map<string, Promise<string[]>>()): MavenVersionNormaliser {
  const repo = (deps.mavenRepo ?? MAVEN_CENTRAL).replace(/\/+$/, '');
  const list = (name: string) => {
    let p = listings.get(name);
    if (!p) {
      p = (async () => {
        const url = `${repo}/${mavenMetadataPath(name)}`;
        const res = await deps.http.request({ method: 'GET', url, headers: { accept: 'application/xml' }, timeoutMs: deps.timeoutMs ?? 30_000 });
        if (res.status !== 200) throw new Error(`HTTP ${res.status}`);
        return parseMavenMetadata(bodyText(res.body));
      })();
      listings.set(name, p);
    }
    return p;
  };
  return async (name, version) => {
    const v = version.trim();
    const hard = mavenHardVersion(v);
    if (hard !== undefined) return hard;
    if (isMavenPlaceholder(v)) { gaps.push(`${name}: version ${v} is an unresolved property`); return undefined; }
    if (!/^[[(]/.test(v)) return v;
    const range = parseMavenRange(v);
    if (!range) { gaps.push(`${name}: version range ${v} is malformed`); return undefined; }
    let versions: string[];
    try {
      versions = await list(name);
    } catch (e) {
      gaps.push(`${name}: version range ${v} not resolved (versions unavailable: ${e instanceof Error ? e.message : 'error'})`);
      return undefined;
    }
    let best: string | undefined;
    for (const c of versions) {
      if (/-SNAPSHOT$/i.test(c) || !inMavenRange(c, range, deps.compare)) continue;
      try {
        if (best === undefined || deps.compare(c, best) > 0) best = c;
      } catch { /* outside the scheme: skip */ }
    }
    if (best === undefined) gaps.push(`${name}: version range ${v} not resolved (no published version matches)`);
    return best;
  };
}

/**
 * Direct requirements of one published artifact version from deps.dev (which resolves that artifact's parent POMs,
 * properties and dependencyManagement). test/provided/system/import scopes, optional and pom-typed entries are dropped:
 * Maven never propagates them transitively. Cached per run.
 */
export function depsDevRequirements(
  deps: MavenGraphDeps, gaps: string[], normalise: MavenVersionNormaliser = mavenVersionNormaliser(deps, gaps),
): (name: string, version: string) => Promise<Requirement[]> {
  const depsDev = (deps.depsDevBase ?? 'https://api.deps.dev/v3').replace(/\/+$/, '');
  const timeoutMs = deps.timeoutMs ?? 30_000;
  const reqCache = new Map<string, Promise<Requirement[]>>();
  return (name, version) => {
    const k = `${name}@${version}`;
    let p = reqCache.get(k);
    if (!p) {
      p = (async () => {
        const url = `${depsDev}/systems/maven/packages/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}:requirements`;
        const res = await deps.http.request({ method: 'GET', url, headers: { accept: 'application/json' }, timeoutMs });
        if (res.status !== 200) throw new Error(`HTTP ${res.status} for ${k} requirements`);
        const body = JSON.parse(bodyText(res.body)) as { maven?: { dependencies?: RawRequirement[] } };
        const out: Requirement[] = [];
        const unresolved: string[] = [];
        // The requiring artifact's own coordinates, for ${project.*} references deps.dev leaves unexpanded.
        const own = new Map([['project.groupId', name.split(':')[0]!], ['project.version', version], ['pom.groupId', name.split(':')[0]!], ['pom.version', version]]);
        const expand = (x: string | undefined) => x?.replace(/\$\{([\w.]+)\}/g, (m, k: string) => own.get(k) ?? m);
        for (const r of body.maven?.dependencies ?? []) {
          // deps.dev lists the parent POM among the dependencies (origin "parent"): build metadata, not a jar.
          // `name` is "" when the POM wrote it with ${project.groupId} (dogfood WebGoat: jaxb-runtime -> jaxb-core).
          if (r.origin === 'parent' || !(r.resolvedName || r.name)) continue;
          const scope = (r.resolvedScope || r.scope || 'compile').toLowerCase();
          if (scope === 'test' || scope === 'provided' || scope === 'system' || scope === 'import') continue;
          if ((r.resolvedOptional || r.optional) === 'true') continue;
          if ((r.resolvedType || r.type || 'jar') === 'pom') continue;
          const rn = expand(r.resolvedName || r.name);
          const raw = expand(r.resolvedVersion);
          if (!rn || rn.includes('${') || !raw || raw.includes('${')) { unresolved.push(r.name || rn || '?'); continue; }
          // "[2.6.2]" -> 2.6.2; a real range -> the highest published version in it (never a raw range downstream).
          const rv = await normalise(rn, raw);
          if (rv === undefined) continue;
          out.push({ name: rn, version: rv, scope: scope === 'runtime' ? 'runtime' : 'compile', exclusions: (r.exclusions ?? []).map(parseExclusion) });
        }
        // deps.dev sometimes also returns the raw, unexpanded twin of a requirement it resolved: not a gap.
        const artifact = (n: string) => n.slice(n.lastIndexOf(':') + 1);
        for (const u of unresolved) if (!out.some((o) => artifact(o.name) === artifact(u))) gaps.push(`${k}: requirement ${u} has no resolvable version`);
        return out;
      })();
      reqCache.set(k, p);
    }
    return p;
  };
}

export async function resolveMavenGraph(declared: GradleDependency[], deps: MavenGraphDeps): Promise<MavenGraphResult> {
  return createMavenGraphResolver(deps).resolve(declared);
}

/**
 * resolveMavenGraph with lookups shared across calls: Gradle resolves every configuration of every module
 * separately, and those graphs mostly share artifacts. Platform POMs, deps.dev graphs and requirements, and version
 * listings are fetched once per resolver; each `resolve` applies Gradle's conflict resolution to its own declarations.
 * Lookup gaps are reported by every call that depends on the failed lookup.
 */
export interface MavenGraphResolver {
  resolve(declared: GradleDependency[]): Promise<MavenGraphResult>;
}

/** `path`: the packages between the direct dependency and this one ("name@version"), nearest first. */
type GraphOccurrence = { name: string; version: string; path: string[] };

export function createMavenGraphResolver(deps: MavenGraphDeps): MavenGraphResolver {
  const depsDev = (deps.depsDevBase ?? 'https://api.deps.dev/v3').replace(/\/+$/, '');
  const repo = (deps.mavenRepo ?? MAVEN_CENTRAL).replace(/\/+$/, '');
  const timeoutMs = deps.timeoutMs ?? 30_000;
  // Lookup gaps are keyed by the lookup that produced them, so each resolve() reports the ones it depended on.
  const lookupGaps = new Map<string, string[]>();
  const tracked = <T>(key: string, fn: (gaps: string[]) => Promise<T>) => {
    const gaps: string[] = [];
    lookupGaps.set(key, gaps);
    return fn(gaps);
  };
  const normCache = new Map<string, Promise<string | undefined>>();
  const listings = new Map<string, Promise<string[]>>();
  const normaliserFor = (gaps: string[]): MavenVersionNormaliser => mavenVersionNormaliser(deps, gaps, listings);
  // Normalisation results are shared; the gaps a normalisation produced are replayed into the caller's gaps.
  const normalise = (name: string, version: string, into: string[]): Promise<string | undefined> => {
    const key = `norm|${name}@${version}`;
    let p = normCache.get(key);
    if (!p) {
      p = tracked(key, (gaps) => normaliserFor(gaps)(name, version));
      normCache.set(key, p);
    }
    return p.then((v) => { into.push(...(lookupGaps.get(key) ?? [])); return v; });
  };
  const reqGaps: string[] = [];
  const requirements = depsDevRequirements(deps, reqGaps, normaliserFor(reqGaps));
  const platformCache = new Map<string, Promise<Map<string, string> | undefined>>();
  const graphCache = new Map<string, Promise<GraphOccurrence[] | undefined>>();

  return {
    async resolve(declared) {
      const gaps: string[] = [];
      const reqGapsBefore = reqGaps.length;
      const usedLookups: string[] = [];
      // Total: a version outside the scheme never aborts the build (it used to drop every package of it); it loses.
      const max = (a: string | undefined, b: string): string => {
        if (a === undefined) return b;
        try {
          return deps.compare(b, a) > 0 ? b : a;
        } catch (e) {
          gaps.push(`cannot order versions ${a} and ${b} (${e instanceof Error ? e.message : 'error'})`);
          return a;
        }
      };

      // 1. Platforms (BOMs): managed versions for undeclared versions, and constraints on the whole graph.
      const managed = new Map<string, string>();
      for (const p of declared.filter((d) => d.kind === 'platform')) {
        if (!p.version) { gaps.push(`platform ${p.name} has no version`); continue; }
        const version = await normalise(p.name, p.version, gaps);
        if (version === undefined) continue;
        const key = `platform|${p.name}@${version}`;
        let pm = platformCache.get(key);
        if (!pm) {
          pm = tracked(key, async (lg) => {
            const [g, a] = p.name.split(':') as [string, string];
            const url = `${repo}/${g.replace(/\./g, '/')}/${a}/${version}/${a}-${version}.pom`;
            try {
              const res = await deps.http.request({ method: 'GET', url, timeoutMs });
              if (res.status !== 200) throw new Error(`HTTP ${res.status}`);
              const out = new Map<string, string>();
              for (const d of parsePom(`${a}-${version}.pom`, bodyText(res.body))) if (d.resolved) out.set(d.name, d.resolved);
              return out;
            } catch (e) {
              lg.push(`platform ${p.name}:${version} could not be read (${e instanceof Error ? e.message : 'error'})`);
              return undefined;
            }
          });
          platformCache.set(key, pm);
        }
        usedLookups.push(key);
        for (const [n, v] of (await pm) ?? []) managed.set(n, max(managed.get(n), v));
      }

      const constraints = new Map<string, string>(managed);
      for (const c of declared.filter((d) => d.kind === 'constraint')) {
        const version = c.version ? await normalise(c.name, c.version, gaps) : undefined;
        if (version) constraints.set(c.name, max(constraints.get(c.name), version));
      }

      // 2. Direct dependencies with a version (declared, or from a platform).
      const directs: (GradleDependency & { version: string })[] = [];
      for (const d of declared.filter((x) => x.kind === 'dependency')) {
        const written = d.version ?? managed.get(d.name);
        if (!written) { gaps.push(`${d.name} (${d.configuration}) has no resolvable version`); continue; }
        const version = await normalise(d.name, written, gaps);
        if (!version) continue;
        directs.push({ ...d, version });
      }

      const MAX_DEPTH = 12;
      const walkRequirements = async (root: string, version: string, excludes: [string, string | undefined][], lg: string[]): Promise<GraphOccurrence[]> => {
        const found = new Map<string, { version: string; path: string[] }>();
        const queue: { name: string; version: string; excl: [string, string | undefined][]; depth: number; path: string[] }[] = [{ name: root, version, excl: excludes, depth: 0, path: [] }];
        const visited = new Set<string>();
        while (queue.length) {
          const cur = queue.shift()!;
          const key = `${cur.name}@${cur.version}`;
          if (visited.has(key) || cur.depth > MAX_DEPTH) continue;
          visited.add(key);
          let reqs: Requirement[];
          try {
            reqs = await requirements(cur.name, cur.version);
          } catch (e) {
            lg.push(`transitive dependencies of ${key} unknown (${e instanceof Error ? e.message : 'error'})`);
            continue;
          }
          for (const r of reqs) {
            if (matchesExclusion(r.name, cur.excl)) continue;
            // Maven nearest-wins inside one artifact's tree: the first (shallowest) version seen is kept.
            const path = cur.depth === 0 ? [] : [...cur.path, `${cur.name}@${cur.version}`];
            if (!found.has(r.name)) found.set(r.name, { version: r.version, path });
            queue.push({ name: r.name, version: r.version, excl: [...cur.excl, ...r.exclusions], depth: cur.depth + 1, path });
          }
        }
        found.delete(root);
        return [...found].map(([name, v]) => ({ name, version: v.version, path: v.path }));
      };

      // The transitive occurrences of one direct dependency (deps.dev graph pruned by its exclusions), cached.
      const graphOf = (d: GradleDependency & { version: string }): Promise<GraphOccurrence[] | undefined> => {
        const key = `graph|${d.name}@${d.version}|${JSON.stringify(d.excludes)}`;
        usedLookups.push(key);
        let p = graphCache.get(key);
        if (!p) {
          p = tracked(key, async (lg) => {
            const url = `${depsDev}/systems/maven/packages/${encodeURIComponent(d.name)}/versions/${encodeURIComponent(d.version)}:dependencies`;
            let graph: DepsDevGraph;
            try {
              const res = await deps.http.request({ method: 'GET', url, headers: { accept: 'application/json' }, timeoutMs });
              // deps.dev computes full graphs only some time after a release; walk the per-version requirements instead.
              if (res.status === 404) return walkRequirements(d.name, d.version, d.excludes, lg);
              if (res.status !== 200) throw new Error(`HTTP ${res.status}`);
              graph = JSON.parse(bodyText(res.body)) as DepsDevGraph;
            } catch (e) {
              lg.push(`transitive dependencies of ${d.name}:${d.version} unknown (deps.dev: ${e instanceof Error ? e.message : 'error'})`);
              return undefined;
            }
            const nodes = graph.nodes ?? [];
            const children = new Map<number, number[]>();
            for (const e of graph.edges ?? []) {
              if (typeof e.fromNode !== 'number' || typeof e.toNode !== 'number') continue;
              children.set(e.fromNode, [...(children.get(e.fromNode) ?? []), e.toNode]);
            }
            const out: GraphOccurrence[] = [];
            const seen = new Set<number>([0]);
            // Breadth-first, so the first parent recorded for a node is on a shortest path from the root.
            const pathOf = new Map<number, string[]>();
            for (const c of children.get(0) ?? []) if (!pathOf.has(c)) pathOf.set(c, []);
            const queue = [...(children.get(0) ?? [])];
            while (queue.length) {
              const n = queue.shift()!;
              if (seen.has(n)) continue;
              seen.add(n);
              const key = nodes[n]?.versionKey;
              if (!key?.name || !key.version || matchesExclusion(key.name, d.excludes)) continue;
              const version = await normalise(key.name, key.version, lg);
              if (version === undefined) continue;
              const path = pathOf.get(n) ?? [];
              out.push({ name: key.name, version, path });
              for (const c of children.get(n) ?? []) if (!pathOf.has(c)) pathOf.set(c, [...path, `${key.name}@${version}`]);
              queue.push(...(children.get(n) ?? []));
            }
            return out;
          });
          graphCache.set(key, p);
        }
        return p;
      };

      // 3. Per direct dependency: deps.dev graph, pruned by its exclusions.
      type Occ = { version: string; direct: boolean; scope: 'runtime' | 'development'; via: string; chain?: string[] };
      const occurrences = new Map<string, Occ[]>();
      const push = (name: string, o: Occ) => occurrences.set(name, [...(occurrences.get(name) ?? []), o]);
      const uniqueDirects = [...new Map(directs.map((d) => [`${d.name}@${d.version}|${d.scope}|${JSON.stringify(d.excludes)}`, d])).values()];
      const graphs = await mapLimitOrdered(uniqueDirects, deps.concurrency ?? 8, graphOf);
      uniqueDirects.forEach((d, i) => {
        push(d.name, { version: d.version, direct: true, scope: d.scope, via: d.name });
        for (const t of graphs[i] ?? []) push(t.name, { version: t.version, direct: false, scope: d.scope, via: d.name, chain: [`${d.name}@${d.version}`, ...t.path] });
      });

      // 4. Gradle conflict resolution: highest version wins; constraints/platforms raise but never add.
      const packages: ResolvedMavenPackage[] = [];
      for (const [name, occ] of occurrences) {
        let version = occ.reduce<string | undefined>((v, o) => max(v, o.version), undefined)!;
        const c = constraints.get(name);
        if (c) version = max(version, c);
        packages.push({
          name, version,
          direct: occ.some((o) => o.direct),
          scope: occ.some((o) => o.scope === 'runtime') ? 'runtime' : 'development',
          via: [...new Set(occ.filter((o) => !o.direct || o.via !== name).map((o) => o.via))].sort(),
          ...(occ.some((o) => o.direct) ? {} : (() => {
            const chains = shortestChains(occ.flatMap((o) => (o.chain ? [o.chain] : [])));
            return chains.length ? { introducedBy: chains } : {};
          })()),
        });
      }
      packages.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      for (const k of usedLookups) gaps.push(...(lookupGaps.get(k) ?? []));
      gaps.push(...reqGaps.slice(reqGapsBefore));
      return { packages, gaps: [...new Set(gaps)].sort() };
    },
  };
}

/** A direct dependency of a Maven project, as written in its effective POM. */
export interface MavenTreeRoot {
  name: string;
  version: string;
  /** Maven scope as declared (compile when absent). */
  scope?: string;
  exclusions: [string, string | undefined][];
}

export interface MavenTreeInput {
  /** Direct dependencies in declaration order (the order decides "first declaration wins" at equal depth). */
  directs: MavenTreeRoot[];
  /**
   * The project's effective dependencyManagement: pins the version of every TRANSITIVE occurrence (Maven semantics).
   * WP-79 (B4): its exclusions and scope apply to transitive occurrences too.
   */
  managed: ReadonlyMap<string, ManagedDependency>;
  /**
   * Requirements of reactor modules (sibling pom.xml in the same checkout), which are not published: g:a -> their
   * compile/runtime dependencies. Local modules themselves are not reported as packages.
   */
  local?: ReadonlyMap<string, Requirement[]>;
  /** Shared requirement lookup (default: a fresh depsDevRequirements per call). resolveSubtree shares one across calls. */
  requirements?: (name: string, version: string) => Promise<Requirement[]>;
  /** Shared version normaliser (default: a fresh mavenVersionNormaliser per call). */
  normalise?: MavenVersionNormaliser;
}

/**
 * One `<dependencyManagement>` entry as resolveMavenTree applies it to transitive occurrences (EffectivePom.managed
 * entries are structurally compatible). Maven's ClassicDependencyManager: version, scope and exclusions (added to the
 * dependency's own) are managed for every dependency below the direct ones.
 */
export interface ManagedDependency {
  version?: string;
  scope?: string;
  exclusions?: readonly (readonly [string, string | undefined])[];
}

type MavenScope = 'compile' | 'runtime' | 'provided' | 'test';
const SCOPE_RANK: Record<MavenScope, number> = { compile: 4, runtime: 3, provided: 2, test: 1 };

/**
 * Maven's scope table (maven-resolver JavaScopeDeriver): the scope a transitive dependency gets under a parent of the
 * given scope. A test child (only possible through a managed scope) stays test; under compile the child keeps its own.
 */
function mediateScope(parent: MavenScope, child: MavenScope): MavenScope {
  if (child === 'test') return 'test';
  if (parent === 'compile') return child;
  if (parent === 'runtime' || parent === 'test') return parent;
  return 'provided';
}

/**
 * Maven project resolution WITHOUT running Maven, for pom.xml projects. Unlike resolveMavenGraph (Gradle:
 * highest version wins, constraints only raise), this follows Maven 3:
 *   - breadth-first from the project's direct dependencies; the NEAREST occurrence of a groupId:artifactId wins, the first
 *     declaration wins at equal depth, and the subtree of a losing occurrence is never visited;
 *   - the project's dependencyManagement (inherited + imported BOMs) sets the version of every transitive occurrence, also
 *     to a LOWER version (dogfood WebGoat: commons-lang3 3.14.0 via a property override of the Spring Boot BOM);
 *   - exclusions accumulate down each path; transitive optional/test/provided dependencies are dropped (deps.dev
 *     requirements, see depsDevRequirements);
 *   - scopes are mediated (test -> test, provided -> provided, runtime parent -> runtime); test/provided -> 'development'.
 * Requirements per artifact version come from deps.dev (its own parent/properties/dependencyManagement resolved there).
 */
export async function resolveMavenTree(input: MavenTreeInput, deps: MavenGraphDeps): Promise<MavenGraphResult> {
  const gaps: string[] = [];
  const normalise = input.normalise ?? mavenVersionNormaliser(deps, gaps);
  const requirements = input.requirements ?? depsDevRequirements(deps, gaps, normalise);
  interface Node { name: string; version: string; scope: MavenScope; excl: [string, string | undefined][]; via: string; direct: boolean; parentScope?: MavenScope; path: string[] }
  const selected = new Map<string, { version: string; scope: MavenScope; direct: boolean; via: Set<string>; path: string[] }>();
  const toScope = (s: string | undefined): MavenScope | undefined => {
    const x = (s ?? 'compile').toLowerCase();
    return x === 'compile' || x === 'runtime' || x === 'provided' || x === 'test' ? x : undefined;
  };
  let level: Node[] = [];
  for (const d of input.directs) {
    const scope = toScope(d.scope);
    if (!scope) continue; // system / import: not a resolvable artifact
    if (!d.version || isMavenPlaceholder(d.version)) {
      // B6: `@x@` is replaced only by the build's resource filtering; worded so the typed gap is 'unresolved-version'.
      gaps.push(/@[A-Za-z0-9_.-]+@/.test(d.version ?? '') && !d.version!.includes('${')
        ? `${d.name} has no resolvable version (${d.version}: a resource-filtering placeholder, unresolvable version)`
        : `${d.name} has no resolvable version (${d.version || 'none'})`);
      continue;
    }
    const version = await normalise(d.name, d.version);
    if (version === undefined) continue;
    level.push({ name: d.name, version, scope, excl: d.exclusions, via: d.name, direct: true, path: [] });
  }
  const MAX_DEPTH = 32;
  for (let depth = 0; level.length && depth <= MAX_DEPTH; depth++) {
    const winners: Node[] = [];
    for (const n of level) {
      const prev = selected.get(n.name);
      if (prev) {
        prev.via.add(n.via);
        if (SCOPE_RANK[n.scope] > SCOPE_RANK[prev.scope]) prev.scope = n.scope;
        continue;
      }
      const m = n.direct ? undefined : input.managed.get(n.name);
      const pinned = m?.version;
      const managedVersion = pinned && !isMavenPlaceholder(pinned) ? await normalise(n.name, pinned) : undefined;
      const node = { ...n, version: managedVersion ?? n.version };
      if (m) {
        // B4 (dubbo -compatible: logback-classic excluded from a managed spring-boot-starter-logging): managed
        // exclusions prune this occurrence's subtree, and a managed scope replaces its own before mediation.
        for (const [g, a] of m.exclusions ?? []) if (!node.excl.some(([x, y]) => x === g && y === a)) node.excl = [...node.excl, [g, a]];
        const ms = m.scope ? toScope(m.scope) : undefined;
        if (ms) node.scope = mediateScope(n.parentScope ?? 'compile', ms);
      }
      selected.set(n.name, { version: node.version, scope: node.scope, direct: n.direct, via: new Set([n.via]), path: n.path });
      winners.push(node);
    }
    const reqs = await mapLimitOrdered(winners, deps.concurrency ?? 8, async (w): Promise<Requirement[]> => {
      const local = input.local?.get(w.name);
      if (local) return local;
      try {
        return await requirements(w.name, w.version);
      } catch (e) {
        gaps.push(`transitive dependencies of ${w.name}@${w.version} unknown (${e instanceof Error ? e.message : 'error'})`);
        return [];
      }
    });
    const next: Node[] = [];
    winners.forEach((w, i) => {
      for (const r of reqs[i]!) {
        if (matchesExclusion(r.name, w.excl)) continue;
        next.push({
          name: r.name, version: r.version, scope: mediateScope(w.scope, r.scope), excl: [...w.excl, ...r.exclusions], via: w.via, direct: false, parentScope: w.scope,
          path: [...w.path, `${w.name}@${w.version}`],
        });
      }
    });
    level = next;
  }
  if (level.length) gaps.push(`dependency tree deeper than ${MAX_DEPTH} levels was truncated`);
  const packages: ResolvedMavenPackage[] = [];
  for (const [name, s] of selected) {
    if (input.local?.has(name)) continue;
    packages.push({
      name, version: s.version, direct: s.direct,
      scope: SCOPE_RANK[s.scope] >= SCOPE_RANK.runtime ? 'runtime' : 'development',
      via: [...s.via].filter((v) => v !== name).sort(),
      ...(!s.direct && s.path.length ? { introducedBy: [s.path] } : {}),
    });
  }
  packages.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return { packages, gaps: [...new Set(gaps)].sort() };
}

async function mapLimitOrdered<T, R>(items: T[], limit: number, fn: (t: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let i = 0;
  const worker = async () => { while (i < items.length) { const k = i++; out[k] = await fn(items[k]!); } };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, worker));
  return out;
}

interface RawRequirement {
  name?: string; scope?: string; optional?: string; type?: string; exclusions?: string[]; origin?: string;
  resolvedName?: string; resolvedVersion?: string; resolvedScope?: string; resolvedOptional?: string; resolvedType?: string;
}
export interface Requirement { name: string; version: string; scope: 'compile' | 'runtime'; exclusions: [string, string | undefined][] }

/** deps.dev exclusions are "group:artifact" with "*" wildcards. */
function parseExclusion(x: string): [string, string | undefined] {
  const [g, a] = x.split(':');
  return [g ?? '*', a === undefined || a === '*' ? undefined : a];
}

function matchesExclusion(name: string, excl: [string, string | undefined][]): boolean {
  const [ng, na] = name.split(':');
  return excl.some(([g, a]) => (g === '*' || g === ng) && (a === undefined || a === na));
}

// ---------------------------------------------------------------- one artifact's subtree

/** Where an artifact version is used: the project context its transitive closure is mediated in. */
export interface MavenSubtreeContext extends MavenGraphDeps {
  /**
   * The project's effective dependencyManagement (inherited + `scope=import` BOMs): pins the version of every
   * transitive occurrence, also to a lower one (Maven semantics). Empty when the artifact is looked at on its own.
   */
  managed?: ReadonlyMap<string, ManagedDependency>;
  /** Exclusions written on the project's declaration of the artifact ("*" wildcards as undefined artifactId). */
  exclusions?: [string, string | undefined][];
  /** Maven scope of that declaration (compile when absent): test/provided subtrees become `development`. */
  scope?: string;
  /** Shared cache (see createMavenSubtreeCache). Default: one cache per context object. */
  cache?: MavenSubtreeCache;
}

export interface MavenSubtree {
  /** groupId:artifactId -> mediated version of every package in the closure, the root excluded. */
  versions: Map<string, string>;
  /** The same packages with scope; `via` is always the root. Sorted by name. */
  packages: ResolvedMavenPackage[];
  gaps: string[];
}

/**
 * Per-run cache of subtrees and of the deps.dev requirement / version-range lookups they share: candidate parent
 * versions mostly pull the same artifacts, so each artifact@version is fetched once. Never outlives a run (an activity
 * call or a CLI scan): published POMs do not change, but deps.dev's view of them can.
 */
export interface MavenSubtreeCache {
  subtrees: Map<string, Promise<MavenSubtree | null>>;
  /** Lazily created from the first context that uses the cache (its http / repositories). */
  lookups?: { requirements: (name: string, version: string) => Promise<Requirement[]>; normalise: MavenVersionNormaliser; gaps: string[] };
}

export function createMavenSubtreeCache(): MavenSubtreeCache {
  return { subtrees: new Map() };
}

function lookupsOf(cache: MavenSubtreeCache, deps: MavenGraphDeps): NonNullable<MavenSubtreeCache['lookups']> {
  if (!cache.lookups) {
    const gaps: string[] = [];
    const normalise = mavenVersionNormaliser(deps, gaps);
    cache.lookups = { requirements: depsDevRequirements(deps, gaps, normalise), normalise, gaps };
  }
  return cache.lookups;
}

const defaultCaches = new WeakMap<MavenSubtreeContext, MavenSubtreeCache>();

function contextKey(ctx: MavenSubtreeContext): string {
  const managed = [...(ctx.managed ?? new Map<string, ManagedDependency>())]
    .map(([k, v]) => `${k}=${v.version ?? ''}/${v.scope ?? ''}/${(v.exclusions ?? []).map(([g, a]) => `${g}:${a ?? '*'}`).sort().join('+')}`)
    .sort()
    .join(',');
  const excl = (ctx.exclusions ?? []).map(([g, a]) => `${g}:${a ?? '*'}`).sort().join(',');
  return `${(ctx.scope ?? 'compile').toLowerCase()}|${excl}|${managed}`;
}

/**
 * The transitive closure of ONE artifact version, mediated like resolveMavenTree resolves a project: the
 * artifact is the single direct dependency, then breadth-first with nearest wins (first declaration at equal depth,
 * losing subtrees not visited), exclusions accumulated per path (the declaration's own first), transitive
 * test/provided/optional dropped, scopes mediated from the declaration's scope, and the PROJECT's dependencyManagement
 * (including its imported BOMs) pinning every transitive version. Each artifact's own parent POMs, properties and BOM
 * imports are deps.dev's resolution of its requirements.
 *
 * Returns null when the artifact version itself is unknown (deps.dev has no requirements for it). Cached per
 * coordinate@version within one context (and per context key when a cache is shared). Mediation AGAINST the project's
 * other direct dependencies (a nearer copy elsewhere in the project) is the caller's job: this is one subtree.
 */
export function resolveSubtree(coordinate: string, version: string, ctx: MavenSubtreeContext): Promise<MavenSubtree | null> {
  let cache = ctx.cache ?? defaultCaches.get(ctx);
  if (!cache) {
    cache = createMavenSubtreeCache();
    defaultCaches.set(ctx, cache);
  }
  const key = `${coordinate}@${version}|${contextKey(ctx)}`;
  let p = cache.subtrees.get(key);
  if (!p) {
    p = computeSubtree(coordinate, version, ctx, cache);
    cache.subtrees.set(key, p);
  }
  return p;
}

async function computeSubtree(coordinate: string, version: string, ctx: MavenSubtreeContext, cache: MavenSubtreeCache): Promise<MavenSubtree | null> {
  const { requirements, normalise } = lookupsOf(cache, ctx);
  // The root must be known: a version deps.dev has never seen is "unknown", not "an empty tree" (which would look fixed).
  try {
    await requirements(coordinate, version);
  } catch (e) {
    ctx.logger?.debug('maven subtree: root requirements unavailable', { error: e instanceof Error ? e.message : 'error' });
    return null;
  }
  const res = await resolveMavenTree(
    {
      directs: [{ name: coordinate, version, exclusions: ctx.exclusions ?? [], ...(ctx.scope ? { scope: ctx.scope } : {}) }],
      managed: ctx.managed ?? new Map(),
      requirements,
      normalise,
    },
    ctx,
  );
  const packages = res.packages.filter((p) => p.name !== coordinate);
  return {
    versions: new Map(packages.map((p) => [p.name, p.version])),
    packages,
    gaps: res.gaps,
  };
}

/**
 * `ParentMetadata.resolveSubtree` (products/watch) over resolveSubtree: name -> version of the closure, null when the
 * version is unknown. One context (and cache) per activity call / scan.
 */
export function createMavenSubtreeResolver(ctx: MavenSubtreeContext): (name: string, version: string) => Promise<Map<string, string> | null> {
  return async (name, version) => (await resolveSubtree(name, version, ctx))?.versions ?? null;
}

/**
 * `ParentMetadata.resolveSubtree` with an optional per-declaration context (the project's dependencyManagement, the
 * declaration's exclusions and scope), as products/watch maven-parent.ts passes it. Every derived context shares one
 * cache, so a run fetches each artifact@version once.
 */
export function createMavenSubtreeMetadata(ctx: MavenSubtreeContext): {
  resolveSubtree(name: string, version: string, context?: MavenDeclarationContext): Promise<Map<string, string> | null>;
} {
  const cache = ctx.cache ?? createMavenSubtreeCache();
  const base: MavenSubtreeContext = { ...ctx, cache };
  return {
    async resolveSubtree(name, version, context) {
      const derived: MavenSubtreeContext = context
        ? {
            ...base,
            ...(context.managed ? { managed: new Map([...context.managed].map(([k, v]) => [k, typeof v === 'string' ? { version: v } : v])) } : {}),
            ...(context.exclusions ? { exclusions: context.exclusions.map(([g, a]): [string, string | undefined] => [g, a]) } : {}),
            ...(context.scope ? { scope: context.scope } : {}),
          }
        : base;
      return (await resolveSubtree(name, version, derived))?.versions ?? null;
    },
  };
}

/** The project side of a declaration (structural twin of products/watch MavenDeclarationContext). */
export interface MavenDeclarationContext {
  managed?: ReadonlyMap<string, string | { version?: string }>;
  exclusions?: readonly (readonly [string, string | undefined])[];
  scope?: string;
}

export interface MavenProjectGraph {
  /** Resolved packages of the module (resolveMavenTree), each with the direct dependencies that pull it in (`via`). */
  packages: ResolvedMavenPackage[];
  /** Effective dependencyManagement (inherited + imported BOMs), interpolated: groupId:artifactId -> version. */
  managed: Map<string, string>;
  /** Direct dependencies as declared in the effective POM (versions completed from dependencyManagement). */
  directs: { name: string; version: string; scope?: string; exclusions: [string, string | undefined][] }[];
  gaps: string[];
}

export interface MavenProjectGraphDeps extends MavenGraphDeps {
  poms?: PomSource;
  sleep?: (ms: number) => Promise<void>;
  /** Shared lookups (see createMavenSubtreeCache), so the project graph and later subtrees fetch each artifact once. */
  cache?: MavenSubtreeCache;
}

/**
 * The resolved graph of ONE pom.xml (WP-65, for "which direct dependency pulls X in"): its local parent chain is read
 * through `readFile` (relativePath, default ../pom.xml), remote parents and BOMs from the repository, then
 * resolveMavenTree. Sibling reactor modules that are not parents are not read (deps.dev does not know them: a gap).
 */
export async function resolveMavenProjectGraph(
  manifestPath: string, readFile: (path: string) => Promise<string | null>, deps: MavenProjectGraphDeps,
): Promise<MavenProjectGraph | null> {
  const local = new Map<string, RawPom>();
  let rel: string | undefined = manifestPath;
  for (let hop = 0; rel !== undefined && hop < 8 && !local.has(rel); hop++) {
    const text = await readFile(rel);
    if (text === null) break;
    let raw: RawPom;
    try {
      raw = readRawPom(text, rel);
    } catch {
      if (hop === 0) return null;
      break;
    }
    local.set(rel, raw);
    const rp = raw.parent ? (raw.parent.relativePath === undefined ? '../pom.xml' : raw.parent.relativePath) : '';
    rel = rp ? joinRel(rel, rp.endsWith('.xml') ? rp : `${rp}/pom.xml`) : undefined;
  }
  const leaf = local.get(manifestPath);
  if (!leaf) return null;
  const poms = deps.poms ?? repositoryPomSource({
    http: deps.http, ...(deps.mavenRepo ? { repositoryUrl: deps.mavenRepo } : {}), ...(deps.logger ? { logger: deps.logger } : {}),
    ...(deps.timeoutMs ? { timeoutMs: deps.timeoutMs } : {}), ...(deps.sleep ? { sleep: deps.sleep } : {}),
  });
  const model = await new EffectivePomBuilder({ source: poms, local }).forLocal(manifestPath, leaf);
  const managed = new Map<string, string>();
  for (const [k, d] of model.managed) if (d.version && !isMavenPlaceholder(d.version)) managed.set(k, d.version);
  const directs = model.dependencies
    .filter((d) => d.version && !isMavenPlaceholder(d.version))
    .map((d) => ({ name: d.name, version: d.version!, ...(d.scope ? { scope: d.scope } : {}), exclusions: d.exclusions }));
  const shared = deps.cache ? lookupsOf(deps.cache, deps) : undefined;
  const res = await resolveMavenTree(
    {
      directs: model.dependencies.map((d) => ({ name: d.name, version: d.version ?? '', exclusions: d.exclusions, ...(d.scope ? { scope: d.scope } : {}) })),
      managed: model.managed,
      ...(shared ? { requirements: shared.requirements, normalise: shared.normalise } : {}),
    },
    deps,
  );
  return { packages: res.packages, managed, directs, gaps: [...new Set([...model.gaps, ...res.gaps])].sort() };
}

function joinRel(from: string, rel: string): string | undefined {
  const i = from.lastIndexOf('/');
  const parts = [...(i < 0 ? [] : from.slice(0, i).split('/')), ...rel.split('/')];
  const out: string[] = [];
  for (const seg of parts) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') {
      if (!out.length) return undefined;
      out.pop();
    } else out.push(seg);
  }
  return out.join('/');
}

/**
 * WP-65 wiring: the metadata Watch's Maven parent-bump planner (products/watch maven-parent.ts, MavenParentMetadata)
 * needs, from one shared cache: published versions (the adapter), resolveSubtree and the module's resolved graph.
 * Create one per scan / activity call, like the npm metadata.
 */
export function createMavenParentMetadata(o: MavenGraphDeps & { versions(name: string): Promise<import('@cvecatcher/contracts').PackageVersion[]> }) {
  const cache = createMavenSubtreeCache();
  const { versions, ...graph } = o;
  return {
    versions,
    ...createMavenSubtreeMetadata({ ...graph, cache }),
    projectGraph: (manifestPath: string, readFile: (path: string) => Promise<string | null>) => resolveMavenProjectGraph(manifestPath, readFile, { ...graph, cache }),
  };
}

/** Up to `max` unique chains, shortest first (stable on ties). */
export function shortestChains(chains: readonly string[][], max = 5): string[][] {
  const seen = new Set<string>();
  const out: string[][] = [];
  for (const c of chains.map((c, i) => ({ c, i })).sort((a, b) => a.c.length - b.c.length || a.i - b.i)) {
    const k = c.c.join('\0');
    if (!c.c.length || seen.has(k)) continue;
    seen.add(k);
    out.push(c.c);
    if (out.length >= max) break;
  }
  return out;
}
