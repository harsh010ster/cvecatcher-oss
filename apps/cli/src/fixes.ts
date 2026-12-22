/**
 * Watch in the CLI: minimal safe upgrades for every (asset, advisory) match, fast.
 *
 * Dogfood (excalidraw): 472 lookups for 121 package@versions took 134 s because every lookup re-downloaded the
 * package's registry metadata (an npm packument can be tens of MB) one at a time, and re-filtered all candidate
 * advisories. Here:
 *   - registry GETs go through a per-run CachingHttpClient (one request per URL per run, concurrent callers share it),
 *     and each adapter's version list is parsed once per package (withVersionCache);
 *   - lookups are memoised per (ecosystem, package, version, advisory) and run with bounded concurrency;
 *   - "other advisories" are grouped by package once.
 * Results are identical to the sequential loop: the result for a match depends only on its inputs, and results are
 * returned in match order.
 *
 * WP-53 (round-2 dogfood issue 15), every proposed version must actually be safe:
 *   - withdrawn advisories never count as "other advisories" (woocommerce: a withdrawn uuid advisory "fixed in 14.0.0"
 *     pushed the target from 11.1.1 to 14.0.0) and a withdrawn advisory never gets a fix;
 *   - sibling advisories are scoped to the asset's ecosystem and package (an npm and a PyPI package can share a name);
 *   - advisory bounds the ecosystem's scheme cannot parse are normalised before the adapter sees them (metabase: 35
 *     "invalid npm version: 13.0" failures left next@15.5.9 without a fix);
 *   - the declared manifest constraint (when the caller knows it) is passed to minimalSafeUpgrade, so a target inside
 *     the declared range is preferred and `withinConstraint` is real.
 */
import type {
  Advisory, AffectedRange, Asset, Ecosystem, EcosystemAdapter, FixCandidate, HttpClient, ManifestDeclaration, MatchCandidate,
  PackageVersion, RangeEvent, VersionRange, VersionScheme,
} from '@cvecatcher/contracts';
import { coerceBoundFor, createSchemeRegistry, normalizePackageName } from '@cvecatcher/matching';

type HttpRequest = Parameters<HttpClient['request']>[0];
type HttpResponse = Awaited<ReturnType<HttpClient['request']>>;

/**
 * Memoises GET responses for the lifetime of one scan (registry metadata does not change meaningfully within a run).
 * Only GETs are cached, keyed by URL + headers; a failed request is not cached, so a retry can succeed. Bodies larger
 * than `maxBodyBytes` (the OSV dump download, ~220 MB for npm) are passed through and not retained.
 */
export class CachingHttpClient implements HttpClient {
  private readonly cache = new Map<string, Promise<HttpResponse>>();
  /** Requests that reached the inner client (tests, timing logs). */
  requests = 0;
  constructor(private readonly inner: HttpClient, private readonly maxBodyBytes = 64 * 1024 * 1024) {}

  request(req: HttpRequest): Promise<HttpResponse> {
    if (req.method !== 'GET') {
      this.requests++;
      return this.inner.request(req);
    }
    const key = JSON.stringify([req.url, Object.entries(req.headers ?? {}).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))]);
    const hit = this.cache.get(key);
    if (hit) return hit;
    this.requests++;
    const p = this.inner.request(req);
    this.cache.set(key, p);
    p.then((res) => { if (res.body.byteLength > this.maxBodyBytes) this.cache.delete(key); }, () => this.cache.delete(key));
    return p;
  }
}

/** Runs fn over items with at most `limit` in flight; results keep input order. */
export async function mapBounded<T, R>(items: readonly T[], limit: number, fn: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]!, i);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, worker));
  return out;
}

/**
 * The same adapter with listVersions memoised per package for this run. Adapters call `this.listVersions` from
 * minimalSafeUpgrade, so the returned view (prototype-linked to the original instance) serves every lookup of a
 * package from one parsed registry response (an npm packument like vite's is ~40 MB of JSON). An adapter that reads
 * versions differently is still correct, just not cached.
 */
export function withVersionCache<A extends EcosystemAdapter>(adapter: A): A {
  const cache = new Map<string, Promise<PackageVersion[]>>();
  const view = Object.create(adapter) as A;
  view.listVersions = (name: string) => {
    let p = cache.get(name);
    if (!p) {
      p = adapter.listVersions.call(view, name);
      cache.set(name, p);
      p.catch(() => cache.delete(name));
    }
    // Callers get their own array: computeMinimalSafeUpgrade only reads, but never share mutable state.
    return p.then((v) => v.slice());
  };
  return view;
}

export interface FixLookupOptions {
  matches: readonly MatchCandidate[];
  advisories: ReadonlyMap<string, Advisory>;
  adapters: Partial<Record<Ecosystem, EcosystemAdapter>>;
  /** One timestamp for the whole run (FixCandidate.foundAt). */
  now: string;
  /** Lookups in flight. Default 8. */
  concurrency?: number;
  log: (msg: string) => void;
  /**
   * The constraint the manifest declares for this asset (e.g. "^9.0.0"), passed to minimalSafeUpgrade. Build it from
   * the manifest declarations with `declaredConstraintLookup`. Absent or undefined = no constraint known.
   */
  constraintFor?: (asset: Asset) => string | undefined;
  /**
   * True when the manifests give several different constraints for the asset (DeclaredConstraints.ambiguous).
   * The fix is then looked up without a constraint and reported `withinConstraint: false` with `constraintUnknown`.
   */
  constraintAmbiguous?: (asset: Asset) => boolean;
  /** Version schemes used to normalise advisory bounds. Default: createSchemeRegistry() from @cvecatcher/matching. */
  schemes?: SchemeLookup;
}

/** The part of a SchemeRegistry this module needs. */
export interface SchemeLookup {
  has(ecosystem: Ecosystem): boolean;
  get(ecosystem: Ecosystem): VersionScheme;
}

/** Fix per match (same order as `matches`); null when there is no adapter, the advisory is malicious or withdrawn, or no fix exists. */
/**
 * A fix as the CLI reports it. `constraintUnknown`: the declared constraints were ambiguous, so `withinConstraint` is
 * not known (reported false). TODO(contracts): `FixCandidate.withinConstraint: boolean | 'unknown'` (WP-64 PR).
 */
export type LookedUpFix = FixCandidate & { constraintUnknown?: true };

export async function lookupFixes(o: FixLookupOptions): Promise<(LookedUpFix | null)[]> {
  const schemes = o.schemes ?? createSchemeRegistry();
  // Live (not withdrawn) advisories per normalised package name, in candidate order. Ecosystem is checked per match.
  const byName = new Map<string, Advisory[]>();
  for (const adv of o.advisories.values()) {
    if (isWithdrawn(adv)) continue;
    const names = new Set(adv.affected.flatMap((r) => (r.packageName ? [nameKey(r.ecosystem, r.packageName)] : [])));
    for (const name of names) {
      const list = byName.get(name);
      if (list) list.push(adv);
      else byName.set(name, [adv]);
    }
  }
  const memo = new Map<string, Promise<LookedUpFix | null>>();
  // One per-package view per (advisory, ecosystem, package): the same range objects on every lookup, so a memoized
  // scheme (memoizeScheme) answers each isAffected once per scan instead of once per finding (dd-trace-java: 43 min).
  const views = new Map<string, Advisory>();
  const view = (a: Advisory, eco: Ecosystem, name: string, scheme: VersionScheme | undefined): Advisory => {
    const k = `${a.id}\u0000${eco}\u0000${name}`;
    let v = views.get(k);
    if (!v) views.set(k, (v = advisoryForUpgrade(a, eco, name, scheme)));
    return v;
  };
  const lookup = (m: MatchCandidate): Promise<LookedUpFix | null> => {
    const adv = o.advisories.get(m.advisoryId);
    const eco = m.asset.ecosystem;
    const adapter = eco ? o.adapters[eco] : undefined;
    if (!adv || !eco || !adapter || adv.malicious || isWithdrawn(adv)) return Promise.resolve(null);
    const scheme = schemes.has(eco) ? schemes.get(eco) : undefined;
    const declared = o.constraintFor?.(m.asset) || undefined;
    const constraint = declared && isVersionConstraint(declared) ? declared : undefined;
    const unknown = !constraint && o.constraintAmbiguous?.(m.asset) === true;
    const key = JSON.stringify([eco, m.asset.name, m.asset.version, adv.id, constraint ?? null, unknown]);
    let p = memo.get(key);
    if (!p) {
      const others = (byName.get(nameKey(eco, m.asset.name)) ?? [])
        .filter((x) => x.id !== adv.id)
        .map((x) => view(x, eco, m.asset.name, scheme))
        .filter((x) => x.affected.length > 0);
      const upgrade = (c: string | undefined) =>
        adapter.minimalSafeUpgrade({
          packageName: m.asset.name,
          currentVersion: m.asset.version,
          ...(c ? { constraint: c } : {}),
          advisory: view(adv, eco, m.asset.name, scheme),
          otherAdvisories: others,
          now: o.now,
        });
      // A constraint only steers the choice: an adapter that cannot evaluate it must not cost the finding its fix.
      p = (constraint ? upgrade(constraint).catch(() => upgrade(undefined)) : upgrade(undefined))
        // Several declared ranges disagree: whether the target fits is unknown. Never report it as fitting.
        .then((f): LookedUpFix | null => (f && unknown ? { ...f, withinConstraint: false, constraintUnknown: true } : f))
        .catch((e: unknown) => {
          o.log(`  fix lookup failed for ${m.asset.name}@${m.asset.version}: ${(e as Error).message}`);
          return null;
        });
      memo.set(key, p);
    }
    return p;
  };
  return mapBounded(o.matches, o.concurrency ?? 8, lookup);
}

/**
 * Whether a declared constraint is a version range at all. Manifests also hold specs that name no versions
 * (`workspace:*`, `npm:alias@1`, `file:../x`, git URLs and `user/repo` shorthands, dist-tags such as `latest`, Composer
 * `dev-main` branches, Maven `${prop}` / `LATEST`). Schemes answer `false` for those (they do not throw), which would
 * make every target "outside the constraint", so they are not passed on: the fix is computed as with no constraint.
 * A real range that excludes the installed version (manifest ahead of its lockfile) IS passed on and steers the target.
 */
export function isVersionConstraint(constraint: string): boolean {
  const c = constraint.trim();
  if (!c) return false;
  if (/^[a-z][a-z0-9+.-]*:/i.test(c)) return false; // workspace:, npm:, file:, link:, git+https:, github:, catalog:, ...
  if (/^(\.{0,2}\/|~\/)/.test(c)) return false; // local paths
  if (/^[\w.-]+\/[\w.-]+(#.*)?$/.test(c) && !/^[\d<>=~^*]/.test(c)) return false; // npm "user/repo" shorthand
  if (/^[a-z][a-z-]*$/i.test(c)) return false; // dist-tags and keywords: latest, next, beta, LATEST, RELEASE
  if (/^dev-/i.test(c)) return false; // Composer branch
  if (c.includes('${')) return false; // unresolved build property
  return true;
}

/** A withdrawn advisory is not a vulnerability: it never needs a fix and never makes a version unclean. */
export function isWithdrawn(adv: Pick<Advisory, 'withdrawn'>): boolean {
  return typeof adv.withdrawn === 'string' && adv.withdrawn.trim() !== '';
}

function nameKey(ecosystem: Ecosystem | undefined, name: string): string {
  // Names are grouped case-insensitively (a superset of every ecosystem's rule); rangeIsFor() then decides exactly.
  return ecosystem ? normalizePackageName(ecosystem, name).toLowerCase() : name.toLowerCase();
}

function rangeIsFor(r: AffectedRange, ecosystem: Ecosystem, packageName: string): boolean {
  if (!r.packageName) return false;
  if (r.ecosystem !== undefined && r.ecosystem !== ecosystem) return false;
  return normalizePackageName(ecosystem, r.packageName) === normalizePackageName(ecosystem, packageName);
}

/**
 * The advisory as minimalSafeUpgrade should see it for one (ecosystem, package):
 *  - only the affected entries for this package in this ecosystem (other packages/ecosystems are irrelevant, and a
 *    range from another ecosystem evaluated with this scheme throws or misorders);
 *  - every bound made valid for the scheme (see normaliseRange), so a single odd bound such as npm "13.0" no longer
 *    fails the whole lookup. Without a scheme the ranges are passed through unchanged.
 * Pure; the input is not mutated.
 */
export function advisoryForUpgrade(adv: Advisory, ecosystem: Ecosystem, packageName: string, scheme: VersionScheme | undefined): Advisory {
  const affected = adv.affected
    .filter((r) => rangeIsFor(r, ecosystem, packageName))
    .map((r) => (scheme ? { ...r, ranges: r.ranges.map((v) => normaliseRange(scheme, v)) } : r));
  return { ...adv, affected };
}

/**
 * Makes every bound of a SEMVER/ECOSYSTEM range valid in the scheme, erring on the side of "affected" (a target must
 * be safe under the widest reading of the advisory):
 *  - valid bounds and "0" / limit "*" are kept;
 *  - a lossless coercion ("13.0" -> "13.0.0", "2026.05.1" -> "2026.5.1") replaces the value;
 *  - a lossy coercion (a suffix dropped, so the value is BELOW the real bound): `introduced` keeps the lower value,
 *    `introduced_exclusive` becomes an inclusive `introduced`, `fixed` becomes `last_affected` of the lower value,
 *    `last_affected` keeps it, and `limit` is lifted to "*";
 *  - an unparseable bound: `introduced*` becomes "0", a closer is dropped (the range stays open), `limit` becomes "*".
 * GIT ranges are returned as is (the evaluators skip them).
 */
export function normaliseRange(scheme: VersionScheme, range: VersionRange): VersionRange {
  if (range.type === 'GIT') return range;
  const events: RangeEvent[] = [];
  for (const e of range.events) {
    if ('introduced' in e) {
      if (e.introduced === '0') { events.push(e); continue; }
      const c = coerceBoundFor(scheme, e.introduced);
      events.push({ introduced: c ? c.value : '0' });
    } else if ('introduced_exclusive' in e) {
      const c = coerceBoundFor(scheme, e.introduced_exclusive);
      events.push(!c ? { introduced: '0' } : c.lossy ? { introduced: c.value } : { introduced_exclusive: c.value });
    } else if ('fixed' in e) {
      const c = coerceBoundFor(scheme, e.fixed);
      if (c) events.push(c.lossy ? { last_affected: c.value } : { fixed: c.value });
    } else if ('last_affected' in e) {
      const c = coerceBoundFor(scheme, e.last_affected);
      if (c) events.push({ last_affected: c.value });
    } else {
      if (e.limit === '*') { events.push(e); continue; }
      const c = coerceBoundFor(scheme, e.limit);
      events.push({ limit: c && !c.lossy ? c.value : '*' });
    }
  }
  return { ...range, events };
}

/** What the manifests say about an asset's constraint: one constraint, ambiguity (several differ), or nothing. */
export interface ConstraintResolution {
  constraint?: string;
  /** Several different constraints apply (e.g. two workspace members): `withinConstraint` is unknown, never a guess. */
  ambiguous?: true;
}

/**
 * Resolves an asset's declared constraint from manifest declarations, workspace-aware (WP-64, integrator answer 2).
 * Only direct dependencies get a constraint (a transitive copy is not bound by a range written for a direct one);
 * empty constraints are ignored. In order, the first level that declares the package decides:
 *  1. the asset's own manifest (a workspace member's direct dependency is attributed to `<member>/package.json`);
 *  2. the manifests in the same directory (an asset attributed to a lockfile: the package.json beside it);
 *  3. a member asset: the nearest ancestor directory's manifests, up to the root (fallback to the root manifest);
 *  4. a lockfile asset: the manifests of the workspace members below it.
 * At the deciding level, one distinct constraint is the answer; several distinct ones are `ambiguous`.
 */
export function constraintResolver(declarations: readonly ManifestDeclaration[], ecosystem?: Ecosystem): (asset: Asset) => ConstraintResolution {
  // With an ecosystem, names compare by its rule (PyPI "Django" == "django", Composer is case-insensitive).
  const norm = (n: string) => (ecosystem ? normalizePackageName(ecosystem, n) : n);
  const byPath = new Map<string, Set<string>>();
  const byDir = new Map<string, Set<string>>();
  /** name -> [dir, constraint] for every declaration (descendant search). */
  const byName = new Map<string, [string, string][]>();
  const add = (map: Map<string, Set<string>>, key: string, c: string) => {
    const s = map.get(key);
    if (s) s.add(c);
    else map.set(key, new Set([c]));
  };
  for (const d of declarations) {
    const c = d.constraint.trim();
    if (!d.direct || !c) continue;
    const n = norm(d.name);
    add(byPath, `${d.manifestPath}\0${n}`, c);
    add(byDir, `${dirOf(d.manifestPath)}\0${n}`, c);
    const list = byName.get(n);
    if (list) list.push([dirOf(d.manifestPath), c]);
    else byName.set(n, [[dirOf(d.manifestPath), c]]);
  }
  const decide = (s: Set<string>): ConstraintResolution => (s.size === 1 ? { constraint: [...s][0]! } : { ambiguous: true });
  return (asset) => {
    const mp = asset.location.manifestPath;
    if (!asset.location.direct || mp === undefined) return {};
    if (ecosystem && asset.ecosystem !== ecosystem) return {};
    const name = norm(asset.name);
    const exact = byPath.get(`${mp}\0${name}`);
    if (exact) return decide(exact);
    const dir = dirOf(mp);
    const same = byDir.get(`${dir}\0${name}`);
    if (same) return decide(same);
    if (!isLockfilePath(mp)) {
      for (let d = dir; d !== ''; ) {
        d = dirOf(d);
        const up = byDir.get(`${d}\0${name}`);
        if (up) return decide(up);
      }
      return {};
    }
    const below = (byName.get(name) ?? []).filter(([d]) => dir === '' ? d !== '' : d.startsWith(`${dir}/`)).map(([, c]) => c);
    return below.length ? decide(new Set(below)) : {};
  };
}

/**
 * Builds `constraintFor` from manifest declarations (see constraintResolver); ambiguity gives none. Kept for callers
 * that only need the constraint.
 */
export function declaredConstraintLookup(declarations: readonly ManifestDeclaration[], ecosystem?: Ecosystem): (asset: Asset) => string | undefined {
  const resolve = constraintResolver(declarations, ecosystem);
  return (asset) => resolve(asset).constraint;
}

function dirOf(path: string): string {
  const i = path.lastIndexOf('/');
  return i < 0 ? '' : path.slice(0, i);
}

/**
 * Manifest file names, per ecosystem, that hold the constraints a project writes (read from the directory of a direct
 * asset's lockfile: reader-first inventory attributes direct packages to `pnpm-lock.yaml`, `composer.lock`, ...).
 * Lockfiles are never read for constraints: they pin what is installed, not what the project allows.
 */
export const MANIFEST_FILES: Partial<Record<Ecosystem, readonly string[]>> = {
  npm: ['package.json'],
  pypi: ['pyproject.toml', 'requirements.txt', 'requirements.in', 'Pipfile'],
  cargo: ['Cargo.toml'],
  composer: ['composer.json'],
  rubygems: ['Gemfile', 'gems.rb'],
  maven: ['pom.xml', 'build.gradle', 'build.gradle.kts', 'gradle/libs.versions.toml'],
  hex: ['mix.exs'],
  pub: ['pubspec.yaml'],
  go: ['go.mod'],
};

const LOCKFILE = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|deno\.lock|Cargo\.lock|composer\.lock|Gemfile\.lock|gems\.locked|poetry\.lock|Pipfile\.lock|uv\.lock|pdm\.lock|mix\.lock|pubspec\.lock|packages\.lock\.json|go\.sum|[^/]*\.lockfile|cabal\.project\.freeze|stack\.yaml\.lock|Package\.resolved|renv\.lock)$/;

/** True for a lockfile path (constraints are never read from one). */
export function isLockfilePath(path: string): boolean {
  return LOCKFILE.test(path);
}

export interface DeclaredConstraintsOptions {
  /** Assets of the scan; only direct ones with an ecosystem and a manifest path are looked at. */
  assets: readonly Asset[];
  adapters: Partial<Record<Ecosystem, Pick<EcosystemAdapter, 'parseManifest'>>>;
  /** Reads a file relative to the checkout root; null when absent. */
  readFile: (relPath: string) => Promise<string | null>;
  log?: (msg: string) => void;
}

/**
 * The `constraintFor` of lookupFixes, built from the manifests of the scanned checkout. For each direct asset
 * it parses (with the ecosystem adapter's parseManifest) the asset's own manifest, unless that is a lockfile, and the
 * ecosystem's manifest files in its directory and every ancestor, then applies `constraintResolver` per ecosystem (so an npm
 * and a PyPI package with one name never share a constraint). Each file is read and parsed once. A file that cannot
 * be parsed contributes nothing (the constraint is an optimisation; it never fails the scan). Deterministic.
 */
export async function declaredConstraints(o: DeclaredConstraintsOptions): Promise<DeclaredConstraints> {
  const files = new Map<Ecosystem, Set<string>>();
  for (const a of o.assets) {
    const eco = a.ecosystem;
    const mp = a.location.manifestPath;
    if (!eco || !a.location.direct || mp === undefined || !o.adapters[eco]) continue;
    let set = files.get(eco);
    if (!set) files.set(eco, (set = new Set()));
    if (!isLockfilePath(mp)) set.add(mp);
    // The asset's directory and every ancestor up to the root (a member falls back to the root manifest).
    for (let dir = dirOf(mp); ; dir = dirOf(dir)) {
      for (const f of MANIFEST_FILES[eco] ?? []) set.add(dir ? `${dir}/${f}` : f);
      if (dir === '') break;
    }
  }
  const lookups = new Map<Ecosystem, (asset: Asset) => ConstraintResolution>();
  const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
  for (const eco of [...files.keys()].sort(cmp)) {
    const adapter = o.adapters[eco]!;
    const decls: ManifestDeclaration[] = [];
    for (const path of [...files.get(eco)!].sort(cmp)) {
      const text = await o.readFile(path);
      if (text === null) continue;
      try {
        decls.push(...adapter.parseManifest(path, text));
      } catch (e) {
        o.log?.(`  declared constraints: could not parse ${path} (${(e as Error).name})`);
      }
    }
    lookups.set(eco, constraintResolver(decls, eco));
  }
  const resolve = (asset: Asset): ConstraintResolution => (asset.ecosystem ? lookups.get(asset.ecosystem)?.(asset) ?? {} : {});
  return Object.assign((asset: Asset) => resolve(asset).constraint, { resolve, ambiguous: (asset: Asset) => resolve(asset).ambiguous === true });
}

/** `constraintFor` for lookupFixes, plus the resolution behind it (ambiguity: see constraintResolver). */
export type DeclaredConstraints = ((asset: Asset) => string | undefined) & {
  resolve(asset: Asset): ConstraintResolution;
  ambiguous(asset: Asset): boolean;
};
