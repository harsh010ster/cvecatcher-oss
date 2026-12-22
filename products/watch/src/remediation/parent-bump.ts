/**
 * Parent-bump selection: the lowest version of a DIRECT dependency whose dependency tree no longer
 * installs a vulnerable version of a transitive package.
 *
 * Two kinds of registry metadata are supported, per ecosystem:
 *  - `dependencies(name, version)`: the RANGES a version declares (npm packuments). We walk every chain the lockfile
 *    shows (direct > ... > vulnerable) through the candidate parent's ranges.
 *  - `resolveSubtree(name, version)`: the RESOLVED versions in a version's tree (Maven: one version per module, as
 *    resolveMavenGraph computes it; a BOM's managed versions work the same way).
 *
 * Acceptance rule for a candidate parent version (ranges):
 *  1. at the last hop, the range must exclude every vulnerable version that is ALREADY in the lockfile (otherwise
 *     the package manager keeps the locked, vulnerable copy), and
 *  2. the version a fresh resolution picks (the highest one satisfying the range: npm, pnpm and yarn default) must
 *     not be vulnerable, and
 *  3. if the package is a REQUIRED PEER of that hop, the installed (vulnerable) copy is kept whatever the range says
 *     (pnpm reuses it): no parent version fixes it; the importer must declare the package itself;
 *  4. intermediate hops are followed both through the locked version (if it still satisfies) and the highest
 *     satisfying one; every branch must pass. A hop that disappears (dependency dropped) passes.
 * A candidate whose ranges exclude EVERY published vulnerable version is reported as `strict` (safe even for a
 * resolver that dedupes onto an older copy). The literal "exclude every vulnerable version" rule alone cannot fix
 * real ecosystems: vitest 4.x accepts vite ^6 || ^7 || ^8, and each major has vulnerable early releases.
 *
 * The answer is the lowest version V such that V and every newer stable release of V's major pass.
 * Deterministic: every candidate (bounded to the newest N) is evaluated in ascending order.
 */
import type { FixCandidate, PackageVersion, VersionScheme } from '@cvecatcher/contracts';

export type DependencyRanges = Record<string, string>;

export interface ParentMetadata {
  /** Declared ranges (dependencies + optional + peer) of name@version; null = unknown version. */
  dependencies?(name: string, version: string): Promise<DependencyRanges | null>;
  /**
   * Required (non-optional) peer ranges of name@version. pnpm satisfies a required peer with the copy that is already
   * installed, even when it is out of range (real Renovate PR: vitest 4.1.12 kept vite 5.4.21, `pnpm update --depth
   * Infinity vite` and `pnpm dedupe` too). Optional; without it peers are treated like dependencies.
   */
  requiredPeers?(name: string, version: string): Promise<DependencyRanges | null>;
  /** Resolved name -> version of every package in the tree of name@version (the root excluded); null = unknown. */
  resolveSubtree?(name: string, version: string): Promise<Map<string, string> | null>;
  /** Published versions (used for intermediate hops and the vulnerable package). */
  versions(name: string): Promise<PackageVersion[]>;
}

export interface ParentSelectionInput {
  scheme: VersionScheme;
  parent: { name: string; currentVersions: string[] };
  /** Package-name chains from the parent (exclusive) to the vulnerable package (inclusive). */
  paths: string[][];
  vulnerableName: string;
  isVulnerable(version: string): boolean;
  /** Versions currently locked, per package name (vulnerable package and intermediates). */
  locked: ReadonlyMap<string, readonly string[]>;
  parentVersions: PackageVersion[];
  metadata: ParentMetadata;
  /** Upper bound on candidate versions tried (bounds registry traffic). Default 80. */
  maxCandidates?: number;
}

export interface ParentSelection {
  version: string;
  strict: boolean;
  /** Candidate versions tried, for logs. */
  tried: number;
}

export interface Rejection {
  version: string;
  reason: string;
}

/** Prerelease heuristics across schemes (npm "-rc.1", Maven "-M1"/".Beta1"/"-SNAPSHOT"). */
export function isPrerelease(v: string): boolean {
  return /-/.test(v.replace(/[-.](final|ga|release|jre\d*|android)$/i, '')) || /(alpha|beta|milestone|rc\d*$|snapshot|\.m\d+$|-m\d+$|\.cr\d+$)/i.test(v);
}

function stableAscending(scheme: VersionScheme, versions: PackageVersion[]): string[] {
  return [...new Set(versions.filter((v) => !v.yanked && scheme.isValid(v.version) && !isPrerelease(v.version)).map((v) => v.version))].sort((a, b) =>
    scheme.compare(a, b),
  );
}

function satisfiesSafe(scheme: VersionScheme, v: string, range: string): boolean {
  try {
    return scheme.satisfies(v, range);
  } catch {
    return false;
  }
}

/** Leading numeric component ("4" for 4.1.12, 4.1.100.Final); the whole string when there is none. */
export function majorOf(v: string): string {
  return /^v?(\d+)/.exec(v)?.[1] ?? v;
}

export async function selectParentVersion(input: ParentSelectionInput, rejected: Rejection[] = []): Promise<ParentSelection | null> {
  const { scheme, metadata } = input;
  const floor = [...input.parent.currentVersions].filter((v) => scheme.isValid(v)).sort((a, b) => scheme.compare(a, b)).pop();
  const candidates = stableAscending(scheme, input.parentVersions)
    .filter((v) => floor === undefined || scheme.compare(v, floor) > 0)
    .slice(-(input.maxCandidates ?? 80)); // newest N: the answer is a suffix of the release line

  const versionCache = new Map<string, Promise<string[]>>();
  const published = (name: string) => {
    let p = versionCache.get(name);
    if (!p) {
      p = metadata.versions(name).then((vs) => stableAscending(scheme, vs));
      versionCache.set(name, p);
    }
    return p;
  };
  const maxSatisfying = async (name: string, range: string) => {
    const vs = await published(name);
    for (let i = vs.length - 1; i >= 0; i--) if (satisfiesSafe(scheme, vs[i]!, range)) return vs[i]!;
    return null;
  };

  // Returns null when OK, a reason when not; sets strictOut[0] = false when a published vulnerable version still fits.
  const checkRanges = async (pv: string, strictOut: [boolean]): Promise<string | null> => {
    for (const path of input.paths) {
      let frontier: { name: string; version: string }[] = [{ name: input.parent.name, version: pv }];
      for (let hop = 0; hop < path.length; hop++) {
        const child = path[hop]!;
        const last = hop === path.length - 1;
        const next: { name: string; version: string }[] = [];
        for (const node of frontier) {
          const deps = await metadata.dependencies!(node.name, node.version);
          if (!deps) return `no metadata for ${node.name}@${node.version}`;
          const range = deps[child];
          if (range === undefined) continue; // dependency dropped on this chain
          if (last) {
            const peers = metadata.requiredPeers ? await metadata.requiredPeers(node.name, node.version) : null;
            if (peers && peers[child] !== undefined) {
              const kept = (input.locked.get(child) ?? []).filter((v) => input.isVulnerable(v));
              if (kept.length) return `${node.name}@${node.version} requires ${child} as a peer; the installed ${child}@${kept[0]} is kept`;
            }
            const lockedBad = (input.locked.get(child) ?? []).filter((v) => input.isVulnerable(v) && satisfiesSafe(scheme, v, range));
            if (lockedBad.length) return `${node.name}@${node.version} still accepts locked ${child}@${lockedBad[0]}`;
            const best = await maxSatisfying(child, range);
            if (!best) return `${node.name}@${node.version} requires unpublished ${child}@${range}`;
            if (input.isVulnerable(best)) return `${child}@${best} (highest for ${range}) is vulnerable`;
            if ((await published(child)).some((v) => input.isVulnerable(v) && satisfiesSafe(scheme, v, range))) strictOut[0] = false;
          } else {
            const best = await maxSatisfying(child, range);
            if (!best) return `${node.name}@${node.version} requires unpublished ${child}@${range}`;
            const options = new Set([best]);
            for (const l of input.locked.get(child) ?? []) if (satisfiesSafe(scheme, l, range)) options.add(l);
            for (const v of [...options].sort()) next.push({ name: child, version: v });
          }
        }
        frontier = next;
        if (!frontier.length) break;
      }
    }
    return null;
  };

  const checkResolved = async (pv: string): Promise<string | null> => {
    const tree = await metadata.resolveSubtree!(input.parent.name, pv);
    if (!tree) return `no dependency tree for ${input.parent.name}@${pv}`;
    const v = tree.get(input.vulnerableName);
    if (v !== undefined && input.isVulnerable(v)) return `resolves ${input.vulnerableName}@${v}`;
    return null;
  };

  if (!(metadata.dependencies && input.paths.length) && !metadata.resolveSubtree) return null;
  // "Target or newer" must be safe: a group PR raises the target, and a range resolves to the newest release of the
  // target's major (real Renovate PR: ^4.0.0 resolved 4.1.12, not the computed 4.1.11). So the answer is the lowest
  // version V such that V and every newer release IN V'S MAJOR pass. vite: vitest 4.0.x pass, but 4.1.x requires vite
  // as a peer and keeps the installed 5.4.21, so no vitest version fixes vite. Majors are never crossed by a range.
  const results: { version: string; ok: boolean; strict: boolean }[] = [];
  for (const pv of candidates) {
    const strict: [boolean] = [true];
    const reason = metadata.dependencies && input.paths.length ? await checkRanges(pv, strict) : await checkResolved(pv);
    if (reason !== null) rejected.push({ version: pv, reason });
    results.push({ version: pv, ok: reason === null, strict: strict[0] });
  }
  for (let i = 0; i < results.length; i++) {
    const r = results[i]!;
    if (!r.ok) continue;
    const line = results.slice(i).filter((x) => majorOf(x.version) === majorOf(r.version));
    if (line.every((x) => x.ok)) return { version: r.version, strict: line.every((x) => x.strict), tried: results.length };
  }
  return null;
}

// ---------------------------------------------------------------- runtime peer conflicts

/**
 * A package that has to move together with a parent bump (WP-64, real PR #51): the parent's TARGET version requires a
 * range that the version INSTALLED next to it does not satisfy. pnpm/npm keep an installed required peer even when it
 * is out of range (vitest 4.1.12 requires vite ^6 || ^7 || ^8; the lockfile keeps vite 5.4.21), so the bump alone
 * installs cleanly and fails at runtime / in CI with no explanation.
 *
 * TODO(contracts): FixCandidate.coUpgrades (contract-change request in the WP-64 PR). Until then it rides on the
 * FixCandidate as an extra field (`PlannedFix`), which survives Temporal's JSON payloads and the CLI's JSON report.
 */
export interface CoUpgrade {
  name: string;
  /** The installed version(s) that do not satisfy `range`, comma-separated, ascending. */
  currentVersion: string;
  /** The range the parent's target version declares. */
  range: string;
  /** `parent@targetVersion` that declares the range. */
  requiredBy: string;
  /** 'peer' = a required peer (kept as installed); 'dependency' = a plain dependency the workspace also declares. */
  kind: 'peer' | 'dependency';
  /** Workspace importers that declare the package (sorted). Empty = not declared anywhere: Renovate cannot bump it. */
  declaredIn: string[];
  /** Planned co-upgrade target (only when `declaredIn` is non-empty): the lowest release in `range` with no known advisory. */
  targetVersion?: string;
  /** One line for PR bodies and reports: "co-upgrade vite 5.4.21 -> 6.4.2 ..." or "needs co-upgrade of vite to ^6.0.0". */
  note: string;
}

/** A FixCandidate with the co-upgrades its parent bump needs (see CoUpgrade). */
export type PlannedFix = FixCandidate & { coUpgrades?: CoUpgrade[] };

export interface CoUpgradeInput {
  scheme: VersionScheme;
  metadata: ParentMetadata;
  parent: { name: string; targetVersion: string };
  /** Workspace importers that declare the parent (pnpm `importers`, npm workspace folders). */
  parentImporters: readonly string[];
  /** Every locked version of a package (the lockfile graph). */
  installed(name: string): readonly string[];
  /** Direct declarations of a package in the workspace: importer, resolved version and (when known) graph node. */
  declared(name: string): readonly { importer: string; version: string; node?: string }[];
  /**
   * Hoisting package managers (npm, yarn v1, yarn berry with node-modules): the installed instance of `name` the
   * parent shares with the workspace (its node key), or undefined when there is none / the layout is isolated. Any
   * importer whose declaration resolves to that instance counts for plain-dependency conflicts. Without it (pnpm,
   * PnP) only the parent's own importers count.
   */
  sharedInstance?(name: string): string | undefined;
  /** Advisory check for a co-upgrade target; versions it marks vulnerable are skipped. */
  isVulnerable?(name: string, version: string): Promise<boolean>;
}

/**
 * The co-upgrades a parent bump needs. Deterministic (sorted by name). For each range the target version declares:
 *  - required peer: the version the parent's importer resolves (its own declaration, else every locked copy) must
 *    satisfy the range, otherwise the installed copy is kept and the target breaks at runtime;
 *  - plain dependency: only when the package is used next to the parent, so a second, nested copy splits the runtime
 *    (e.g. two vite instances): with pnpm / PnP (isolated) when the parent's own importer declares it; with a hoisting
 *    package manager also when ANY importer's declaration resolves to the hoisted instance the parent shares
 *    (`sharedInstance`). Other plain dependencies get a fresh copy and are never a conflict.
 * A package not installed at all is fine (peers are auto-installed). A range the scheme cannot parse is skipped.
 */
export async function findCoUpgrades(input: CoUpgradeInput): Promise<CoUpgrade[]> {
  const { scheme, metadata, parent } = input;
  if (!metadata.dependencies) return [];
  const all = (await metadata.dependencies(parent.name, parent.targetVersion)) ?? {};
  const peers = metadata.requiredPeers ? ((await metadata.requiredPeers(parent.name, parent.targetVersion)) ?? {}) : {};
  const importers = new Set(input.parentImporters);
  const out: CoUpgrade[] = [];
  const names = Object.keys(all).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (const name of names) {
    if (name === parent.name) continue;
    const isPeer = peers[name] !== undefined;
    const range = isPeer ? peers[name]! : all[name]!;
    const declaredAll = input.declared(name);
    const shared = isPeer ? undefined : input.sharedInstance?.(name);
    const own = declaredAll.filter((d) => importers.has(d.importer) || (shared !== undefined && d.node === shared)).map((d) => d.version);
    if (!isPeer && own.length === 0) continue;
    const resolved = [...new Set(own.length ? own : input.installed(name))].filter((v) => scheme.isValid(v)).sort((a, b) => scheme.compare(a, b));
    if (!resolved.length) continue;
    const bad = own.length ? resolved.filter((v) => !satisfiesSafe(scheme, v, range)) : resolved.some((v) => satisfiesSafe(scheme, v, range)) ? [] : resolved;
    if (!bad.length) continue;
    // A range nothing published satisfies (or the scheme cannot read) says nothing useful: skip it.
    const published = stableAscending(scheme, await metadata.versions(name));
    const inRange = published.filter((v) => satisfiesSafe(scheme, v, range));
    if (!inRange.length) continue;
    const declaredIn = [...new Set(declaredAll.map((d) => d.importer))].sort();
    let targetVersion: string | undefined;
    if (declaredIn.length) {
      for (const v of inRange) {
        if (!input.isVulnerable || !(await input.isVulnerable(name, v))) { targetVersion = v; break; }
      }
    }
    const requiredBy = `${parent.name}@${parent.targetVersion}`;
    const current = bad.join(', ');
    const note = targetVersion
      ? `co-upgrade ${name} ${current} -> ${targetVersion}: ${requiredBy} requires ${name}@${range}`
      : `needs co-upgrade of ${name} to ${range}: ${requiredBy} requires it${isPeer ? ' as a peer' : ''} and the installed ${name}@${current} does not satisfy it` +
        (declaredIn.length ? '' : ` (${name} is not declared in the workspace, so the bump alone cannot move it)`);
    out.push({ name, currentVersion: current, range, requiredBy, kind: isPeer ? 'peer' : 'dependency', declaredIn, ...(targetVersion ? { targetVersion } : {}), note });
  }
  return out;
}
