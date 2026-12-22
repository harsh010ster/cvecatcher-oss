/**
 * Maven/Gradle parent bumps. For a TRANSITIVE finding, today's fix is a dependencyManagement override of the
 * vulnerable artifact itself. This planner looks for the better change first: bump the DIRECT dependency that pulls the
 * artifact in, to its lowest version whose resolved subtree has a fixed version of the artifact (or drops it) and
 * brings in no advisory the current subtree does not already have.
 *
 * Same shape as the npm planner in remediate.ts (`planParentBump(input, fix, deps, scheme) -> FixCandidate`); the
 * integrator wires it for `adapter.key === 'maven'` (see the PR). Subtrees come from `ParentMetadata.resolveSubtree`
 * (packages/ecosystems `createMavenSubtreeMetadata`: resolveSubtree with Maven 3 mediation, cached per
 * coordinate@version); Watch never imports the ecosystems package itself.
 *
 * Steps:
 *  1. **Who pulls it in.** The module's resolved graph (`projectGraph`, resolveMavenTree with parents and BOMs) gives
 *     `via` (the direct dependencies whose subtree contains the artifact); without it each direct declaration of the
 *     manifest is probed with resolveSubtree. If the project's own dependencyManagement pins the artifact, a parent
 *     bump cannot change the version: the override stays.
 *  2. **The culprit.** Each `via` subtree is resolved at its current version; the culprit is the one whose subtree
 *     resolves a VULNERABLE version. Two or more culprits -> no single bump fixes it (TODO(contracts): parents[]).
 *     Non-culprits already resolve a safe version (or none), so after the bump every remaining copy is safe whichever
 *     one Maven's nearest-wins (or Gradle's highest-wins) picks.
 *  3. **Lowest parent version** (ascending, stable releases newer than the current one, bounded): its subtree must
 *     resolve a safe version of the artifact or none, and every package whose version changed (the parent included)
 *     must not be affected by an advisory that does not already affect its current version. "Target or newer": V and
 *     every newer release of V's major must pass (Renovate and Fix may raise a group to a higher target).
 *  4. Otherwise the plain fix (dependencyManagement override) is returned unchanged, and the reason is logged.
 */
import type { Advisory, AffectedRange, Ecosystem, FixCandidate, Logger, ManifestDeclaration, PackageVersion, VersionScheme } from '@cvecatcher/contracts';
import { samePackage } from '../workflows/status.js';
import { detectFamily, type BuildFile } from './families.js';
import { isPrerelease, majorOf, type ParentMetadata, type Rejection } from './parent-bump.js';
import type { PlanInput, TargetFileReader, WatchRemediationDeps } from './remediate.js';

/** The project side of one declaration: what resolveSubtree mediates the parent's closure with. */
export interface MavenDeclarationContext {
  /** The project's dependencyManagement (inherited + imported BOMs): groupId:artifactId -> version. */
  managed?: ReadonlyMap<string, string>;
  /** Exclusions written on the declaration ([groupId, artifactId | undefined = "*"]). */
  exclusions?: readonly (readonly [string, string | undefined])[];
  /** Maven scope of the declaration (compile when absent). */
  scope?: string;
}

/** The resolved graph of the finding's module (packages/ecosystems `resolveMavenProjectGraph`). */
export interface MavenProjectGraph {
  packages: readonly { name: string; version: string; direct: boolean; via: readonly string[] }[];
  managed: ReadonlyMap<string, string>;
  directs: readonly { name: string; version: string; scope?: string; exclusions: readonly (readonly [string, string | undefined])[] }[];
}

export interface MavenParentMetadata extends ParentMetadata {
  /** Resolved name -> version of name@version's closure (root excluded), mediated in `context`; null = unknown. */
  resolveSubtree(name: string, version: string, context?: MavenDeclarationContext): Promise<Map<string, string> | null>;
  /** The module's resolved graph. Optional: without it the manifest's direct declarations are probed. */
  projectGraph?(manifestPath: string, readFile: TargetFileReader): Promise<MavenProjectGraph | null>;
}

/** Why the override (today's behaviour) was kept. Stable codes for logs, explanations and tests. */
export type MavenOverrideReason =
  | 'no-subtree-metadata'
  | 'manifest-unreadable'
  | 'managed-by-project'
  | 'parent-not-found'
  | 'several-parents'
  | 'parent-version-unknown'
  | 'no-parent-version';

export type MavenParentOutcome =
  | { kind: 'parent-bump'; parent: string; from: string; to: string; tried: number; rejected: Rejection[] }
  | { kind: 'override'; reason: MavenOverrideReason; detail: string; parents?: string[]; rejected: Rejection[] };

export interface MavenParentPlan {
  fix: FixCandidate;
  outcome: MavenParentOutcome;
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const MAX_PROBED = 40;
const DEFAULT_MAX_CANDIDATES = 40;

function rangesOf(advisory: Advisory, ecosystem: Ecosystem, name: string): AffectedRange[] {
  return advisory.affected.filter((r) => (!r.ecosystem || r.ecosystem === ecosystem) && (r.packageName ? samePackage(r.packageName, name) : false));
}

function affected(scheme: VersionScheme, ranges: readonly AffectedRange[], v: string): boolean {
  return ranges.some((r) => {
    try {
      return scheme.isAffected(v, r);
    } catch {
      return false;
    }
  });
}

function bumpOf(scheme: VersionScheme, from: string, to: string): FixCandidate['bump'] {
  try {
    return scheme.bumpType(from, to);
  } catch {
    return 'major';
  }
}

function stableNewer(scheme: VersionScheme, versions: readonly PackageVersion[], floor: string): string[] {
  return [...new Set(versions.filter((v) => !v.yanked && scheme.isValid(v.version) && !isPrerelease(v.version)).map((v) => v.version))]
    .filter((v) => {
      try {
        return scheme.compare(v, floor) > 0;
      } catch {
        return false;
      }
    })
    .sort((a, b) => scheme.compare(a, b));
}

function dirOf(path: string): string {
  const i = path.lastIndexOf('/');
  return i >= 0 ? path.slice(0, i + 1) : '';
}

interface Direct {
  name: string;
  version: string;
  context: MavenDeclarationContext;
  /** Declared constraint (for withinConstraint), when the manifest was parsed. */
  constraint?: string;
}

interface Located {
  managed: ReadonlyMap<string, string>;
  /** Directs whose subtree contains the artifact (any version), sorted by name. */
  vias: Direct[];
}

/** Step 1: the directs that pull the artifact in, from the project graph or by probing. */
async function locate(input: PlanInput, metadata: MavenParentMetadata, readFile: TargetFileReader): Promise<Located | MavenOverrideReason> {
  const asset = input.finding.asset.name;
  const manifest = input.finding.asset.location.manifestPath;
  if (!manifest) return 'manifest-unreadable';

  const graph = metadata.projectGraph ? await metadata.projectGraph(manifest, readFile) : null;
  if (graph) {
    const managed = graph.managed;
    const entry = graph.packages.find((p) => p.name === asset);
    const viaNames = new Set(entry?.via ?? []);
    const vias = graph.directs
      .filter((d) => viaNames.has(d.name) && d.name !== asset)
      .map((d) => ({ name: d.name, version: d.version, context: { managed, exclusions: d.exclusions, ...(d.scope ? { scope: d.scope } : {}) } }));
    return { managed, vias: dedupe(vias) };
  }

  const text = await readFile(manifest);
  if (text === null) return 'manifest-unreadable';
  let decls: ManifestDeclaration[];
  try {
    decls = input.adapter.parseManifest(manifest, text);
  } catch {
    return 'manifest-unreadable';
  }
  // Managed-only POM entries are `direct: false` with a version (adapter README); BOM imports are not pins.
  const managed = new Map<string, string>();
  for (const d of decls) if (!d.direct && d.resolved && d.role !== 'constraint') managed.set(d.name, d.resolved);
  for (const d of decls) if (d.role === 'constraint' && d.resolved && !managed.has(d.name)) managed.set(d.name, d.resolved);
  const directs = decls
    .filter((d) => d.direct && d.role !== 'constraint' && d.name !== asset && (d.resolved ?? d.constraint))
    .sort((a, b) => cmp(a.name, b.name))
    .slice(0, MAX_PROBED);
  const vias: Direct[] = [];
  for (const d of directs) {
    const version = d.resolved ?? d.constraint;
    const context: MavenDeclarationContext = { managed, ...(d.scope === 'development' ? { scope: 'test' } : {}) };
    const tree = await metadata.resolveSubtree(d.name, version, context);
    if (tree?.has(asset)) vias.push({ name: d.name, version, context, constraint: d.constraint });
  }
  return { managed, vias: dedupe(vias) };
}

function dedupe(vias: Direct[]): Direct[] {
  return [...new Map(vias.map((v) => [`${v.name}@${v.version}`, v])).values()].sort((a, b) => cmp(a.name, b.name) || cmp(a.version, b.version));
}

/**
 * Plans the parent bump for a transitive Maven finding, with the reason when it falls back to the override.
 * `fix` is the vulnerable artifact's own fix (minimalSafeUpgrade); it is returned unchanged on fallback.
 */
export async function planMavenParent(input: PlanInput, fix: FixCandidate, deps: WatchRemediationDeps, scheme: VersionScheme): Promise<MavenParentPlan> {
  const { finding, log } = input;
  const asset = finding.asset.name;
  const eco = input.adapter.key;
  const override = (reason: MavenOverrideReason, detail: string, extra: { parents?: string[]; rejected?: Rejection[] } = {}): MavenParentPlan => {
    log.info('maven parent bump: keeping the dependencyManagement override of the vulnerable artifact', {
      reason, ...(extra.parents ? { parents: extra.parents.length } : {}), ...(extra.rejected ? { tried: extra.rejected.length } : {}),
    });
    return { fix, outcome: { kind: 'override', reason, detail, ...(extra.parents ? { parents: extra.parents } : {}), rejected: extra.rejected ?? [] } };
  };

  const metadata = deps.metadata?.(eco) as MavenParentMetadata | undefined;
  if (!metadata?.resolveSubtree || !input.readFile) return override('no-subtree-metadata', 'no subtree metadata or repository access configured');
  const readFile = input.readFile;

  const located = await locate(input, metadata, readFile);
  if (typeof located === 'string') return override(located, 'the manifest could not be read');
  const pinned = located.managed.get(asset);
  if (pinned !== undefined) {
    return override('managed-by-project', `${asset} is pinned to ${pinned} by the project's dependencyManagement; a parent bump cannot change it`);
  }

  const vulnerableRanges = rangesOf(input.advisory, eco, asset);
  const isVulnerable = (v: string) => affected(scheme, vulnerableRanges, v);

  // Step 2: the culprit(s) among the directs that pull the artifact in.
  const currentTrees = new Map<string, Map<string, string>>();
  const culprits: Direct[] = [];
  for (const v of located.vias) {
    const tree = await metadata.resolveSubtree(v.name, v.version, v.context);
    if (!tree) continue;
    currentTrees.set(`${v.name}@${v.version}`, tree);
    const got = tree.get(asset);
    if (got !== undefined && isVulnerable(got)) culprits.push(v);
  }
  const culpritNames = [...new Set(culprits.map((c) => c.name))].sort(cmp);
  if (culpritNames.length === 0) return override('parent-not-found', `no direct dependency resolves a vulnerable ${asset}`);
  if (culpritNames.length > 1) {
    // TODO(contracts): FixCandidate.parents[] - one bump per direct dependency.
    return override('several-parents', `${culpritNames.length} direct dependencies resolve a vulnerable ${asset}`, { parents: culpritNames });
  }
  const mine = culprits.filter((c) => c.name === culpritNames[0]).sort((a, b) => scheme.compare(a.version, b.version));
  const parent = mine[mine.length - 1]!;
  const currentTree = currentTrees.get(`${parent.name}@${parent.version}`)!;

  // Step 3: lowest parent version whose subtree is fixed and adds no advisory.
  let published: PackageVersion[];
  try {
    published = await input.adapter.listVersions(parent.name);
  } catch (e) {
    log.warn('maven parent bump: parent versions unavailable', { error: e instanceof Error ? e.name : 'unknown' });
    return override('parent-version-unknown', `versions of ${parent.name} unavailable`);
  }
  const candidates = stableNewer(scheme, published, parent.version).slice(-(deps.maxCandidates ?? DEFAULT_MAX_CANDIDATES));

  const advisoryIds = new Set([input.advisory.id, ...input.advisory.aliases]);
  const advisoryCache = new Map<string, Promise<Advisory[]>>();
  const advisoriesOf = (name: string) => {
    let p = advisoryCache.get(name);
    if (!p) {
      p = input.advisories.query({ ecosystem: eco, packageName: name }).then((as) =>
        as.filter((a) => !a.withdrawn && !advisoryIds.has(a.id) && !a.aliases.some((x) => advisoryIds.has(x))).sort((a, b) => cmp(a.id, b.id)),
      );
      advisoryCache.set(name, p);
    }
    return p;
  };
  /** An advisory that affects `to` but not `from` (from undefined: the package is new in the tree). */
  const introduced = async (name: string, from: string | undefined, to: string): Promise<string | null> => {
    if (from === to) return null;
    for (const a of await advisoriesOf(name)) {
      const ranges = rangesOf(a, eco, name);
      if (affected(scheme, ranges, to) && (from === undefined || !affected(scheme, ranges, from))) return a.id;
    }
    return null;
  };

  const rejected: Rejection[] = [];
  const evaluated = new Map<string, boolean>();
  const evaluate = async (pv: string): Promise<boolean> => {
    const known = evaluated.get(pv);
    if (known !== undefined) return known;
    const reason = await (async (): Promise<string | null> => {
      const tree = await metadata.resolveSubtree(parent.name, pv, parent.context);
      if (!tree) return `no dependency tree for ${parent.name}@${pv}`;
      const got = tree.get(asset);
      if (got !== undefined && isVulnerable(got)) return `resolves ${asset}@${got}`;
      const self = await introduced(parent.name, parent.version, pv);
      if (self) return `${parent.name}@${pv} is affected by ${self}`;
      for (const [name, v] of [...tree].sort((a, b) => cmp(a[0], b[0]))) {
        const id = await introduced(name, currentTree.get(name), v);
        if (id) return `brings ${name}@${v}, affected by ${id}`;
      }
      return null;
    })();
    if (reason !== null) rejected.push({ version: pv, reason });
    evaluated.set(pv, reason === null);
    return reason === null;
  };

  // Ascending; an answer must hold for every newer release of its major. Higher majors are not evaluated once a
  // lower major has an answer (bounds registry traffic: each candidate is one subtree resolution).
  let answer: string | undefined;
  for (let i = 0; i < candidates.length && answer === undefined; i++) {
    const pv = candidates[i]!;
    if (!(await evaluate(pv))) continue;
    const line = candidates.slice(i + 1).filter((x) => majorOf(x) === majorOf(pv));
    let all = true;
    for (const x of line) if (!(await evaluate(x))) { all = false; break; }
    if (all) answer = pv;
  }
  rejected.sort((a, b) => scheme.compare(a.version, b.version));
  if (answer === undefined) {
    return override('no-parent-version', candidates.length ? `no newer ${parent.name} fixes ${asset} without a new advisory` : `${parent.name}@${parent.version} is its latest release`, {
      parents: [parent.name], rejected,
    });
  }

  const target = await alignWithFamily(input, readFile, scheme, parent.name, answer, evaluate, log);
  const withinConstraint = parent.constraint !== undefined && /^[[(]/.test(parent.constraint.trim()) && (() => {
    try {
      return scheme.satisfies(target, parent.constraint!);
    } catch {
      return false;
    }
  })();
  const planned = { name: parent.name, currentVersion: parent.version, targetVersion: target, bump: bumpOf(scheme, parent.version, target) };
  log.info('maven parent bump planned', {
    parent: planned.name, parent_from: planned.currentVersion, parent_to: planned.targetVersion, parent_bump: planned.bump, tried: evaluated.size,
  });
  return {
    fix: { ...fix, withinConstraint, parent: planned },
    outcome: { kind: 'parent-bump', parent: planned.name, from: planned.currentVersion, to: planned.targetVersion, tried: evaluated.size, rejected },
  };
}

/**
 * When the parent's version is shared with siblings (one property / catalog ref: moshi + moshi-adapters), the target
 * must be a version every member publishes, so Renovate's single variable bump stays valid. BOM families are left to
 * the BOM planner. Falls back to the parent's own answer when no aligned version passes.
 */
async function alignWithFamily(
  input: PlanInput, readFile: TargetFileReader, scheme: VersionScheme, parent: string, answer: string,
  evaluate: (v: string) => Promise<boolean>, log: Logger,
): Promise<string> {
  const manifest = input.finding.asset.location.manifestPath;
  if (!manifest) return answer;
  const dir = dirOf(manifest);
  const files: BuildFile[] = [];
  for (const p of [...new Set([manifest, `${dir}gradle/libs.versions.toml`, `${dir}build.gradle.kts`, `${dir}build.gradle`])]) {
    const content = await readFile(p);
    if (content !== null) files.push({ path: p, content });
  }
  const family = detectFamily(files, parent);
  if (!family || family.bom) return answer;
  const sets: Set<string>[] = [];
  for (const m of family.members.filter((x) => x !== parent).slice(0, 30)) {
    sets.push(new Set((await input.adapter.listVersions(m)).filter((v) => !v.yanked).map((v) => v.version)));
  }
  const parentVersions = stableNewer(scheme, await input.adapter.listVersions(parent), answer);
  for (const v of [answer, ...parentVersions]) {
    if (!sets.every((s) => s.has(v))) continue;
    if (v !== answer && !(await evaluate(v))) continue;
    if (v !== answer) log.info('maven parent bump: aligned with its version family', { family: family.key, members: family.members.length });
    return v;
  }
  log.info('maven parent bump: no version published by the whole family; keeping the parent target', { family: family.key });
  return answer;
}

/** The planner with the npm planner's shape: FixCandidate in, FixCandidate out (`parent` set when a bump exists). */
export async function planMavenParentBump(input: PlanInput, fix: FixCandidate, deps: WatchRemediationDeps, scheme: VersionScheme): Promise<FixCandidate> {
  return (await planMavenParent(input, fix, deps, scheme)).fix;
}
