/**
 * Watch-side remediation planning. Turns "a fixed version of the vulnerable package exists" into a change a
 * remediator can make:
 *  - transitive package  -> bump the DIRECT dependency that pulls it in (FixCandidate.parent);
 *  - version family      -> one aligned target every member publishes (or a BOM bump, via FixCandidate.parent);
 *  - relocated artifact  -> switch to the new coordinates.
 *
 * Local convention until the contract has a field for it (contract-change request in the PR, TODO(contracts)):
 * a RELOCATION is a FixCandidate with `fixedVersions: []` (no version of the old artifact fixes it) and a `parent`
 * naming the replacement artifact. Fix reads it the same way (products/fix/src/remediators/renovate-config.ts).
 */
import { FactoryRegistry } from '@cvecatcher/contracts';
import type {
  Advisory,
  AdvisoryStore,
  AffectedRange,
  Ecosystem,
  EcosystemAdapter,
  Finding,
  FixCandidate,
  Logger,
  PackageVersion,
  VersionScheme,
} from '@cvecatcher/contracts';
import { samePackage } from '../workflows/status.js';
import { alignedTarget, detectFamily, type BuildFile, type VersionFamily } from './families.js';
import { lockedVersions, lockfileKind, parentChains, parseLockfileGraph, yarnWorkspaceDirs, type DependencyGraph } from './lockfile-graph.js';
import { findCoUpgrades, isPrerelease, selectParentVersion, type CoUpgrade, type ParentMetadata, type PlannedFix, type Rejection } from './parent-bump.js';
import { knownRename, type Relocation } from './relocations.js';
import { planMavenParentBump } from './maven-parent.js';

export interface WatchRemediationDeps {
  /** Version schemes (packages/matching in apps/worker), per ecosystem. Nothing below runs without one. */
  schemes: FactoryRegistry<Ecosystem, VersionScheme> | readonly VersionScheme[];
  /**
   * Registry metadata for parent bumps, created once per activity call (so caches never outlive it).
   * npm: createNpmParentMetadata(http). Maven: a `resolveSubtree` backed by resolveMavenGraph (apps/worker).
   */
  metadata?(ecosystem: Ecosystem): ParentMetadata | undefined;
  /** Maven BOM: managed versions (groupId:artifactId -> version) of bom@version. Enables BOM bumps. */
  bomManagedVersions?(bom: string, version: string): Promise<Map<string, string> | null>;
  /** <distributionManagement><relocation> of name@version (Maven POM). Known renames work without it. */
  relocation?(ecosystem: Ecosystem, name: string, version: string): Promise<Relocation | null>;
  /** Max parent versions tried per finding. Default 80. */
  maxCandidates?: number;
}

/** Reads a file of the finding's target at the scanned revision; null when absent or unreadable. */
export type TargetFileReader = (path: string) => Promise<string | null>;

export interface PlanInput {
  finding: Finding;
  advisory: Advisory;
  adapter: EcosystemAdapter;
  advisories: Pick<AdvisoryStore, 'query'>;
  /** Fix of the vulnerable package itself (minimalSafeUpgrade), or null when none exists. */
  fix: FixCandidate | null;
  now: string;
  readFile?: TargetFileReader;
  log: Logger;
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

export function rangesFor(advisory: Advisory, ecosystem: Ecosystem, name: string): AffectedRange[] {
  return advisory.affected.filter(
    (r) => (!r.ecosystem || r.ecosystem === ecosystem) && (r.packageName ? samePackage(r.packageName, name) : false),
  );
}

export function affectedBy(scheme: VersionScheme, ranges: readonly AffectedRange[]): (v: string) => boolean {
  return (v) =>
    ranges.some((r) => {
      try {
        return scheme.isAffected(v, r);
      } catch {
        return false;
      }
    });
}

function dirOf(path: string): string {
  const i = path.lastIndexOf('/');
  return i >= 0 ? path.slice(0, i + 1) : '';
}

function bumpOf(scheme: VersionScheme, from: string, to: string): FixCandidate['bump'] {
  try {
    return scheme.bumpType(from, to);
  } catch {
    return 'major';
  }
}

// ---------------------------------------------------------------- transitive: parent bump

async function readGraph(finding: Finding, readFile: TargetFileReader): Promise<DependencyGraph | null> {
  const manifest = finding.asset.location.manifestPath;
  if (!manifest) return null;
  const dir = dirOf(manifest);
  const paths = [manifest, `${dir}pnpm-lock.yaml`, `${dir}package-lock.json`, `${dir}npm-shrinkwrap.json`, `${dir}yarn.lock`];
  for (const p of [...new Set(paths)]) {
    const text = await readFile(p);
    if (text === null) continue;
    try {
      const g = parseLockfileGraph(p, text, lockfileKind(p) === 'yarn' ? await yarnSiblings(dirOf(p), readFile) : {});
      if (g) return g;
    } catch {
      // not a lockfile we can read; try the next candidate
    }
  }
  return null;
}

/** What a yarn.lock needs from around it: the root package.json, its literal workspace members, .yarnrc.yml. */
async function yarnSiblings(dir: string, readFile: TargetFileReader): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  const put = async (rel: string) => {
    const t = await readFile(`${dir}${rel}`);
    if (t !== null) out[rel] = t;
  };
  await put('package.json');
  await put('.yarnrc.yml');
  for (const m of yarnWorkspaceDirs(out['package.json'])) await put(`${m}/package.json`);
  return out;
}

interface ParentFound {
  name: string;
  /** Workspace importers declaring the parent (lockfile graph only). */
  importers: string[];
  /** Graph nodes of the parent's installed copies (lockfile graph only). */
  nodes: string[];
  currentVersions: string[];
  specifiers: string[];
  paths: string[][];
  locked: Map<string, string[]>;
}

/** The single direct dependency that pulls the asset in, from the lockfile graph. */
function parentFromGraph(graph: DependencyGraph, finding: Finding, log: Logger): ParentFound | null {
  const chains = parentChains(graph, finding.asset.name, finding.asset.version);
  const names = [...new Set(chains.map((c) => c.direct.name))].sort(cmp);
  if (names.length === 0) {
    log.info('parent bump: asset not reachable from a direct dependency in the lockfile');
    return null;
  }
  if (names.length > 1) {
    // TODO(contracts): FixCandidate.parents[] - one bump per direct dependency. A single bump would leave the asset installed.
    log.info('parent bump: several direct dependencies pull the asset in; not supported by FixCandidate.parent', { parents: names.length });
    return null;
  }
  const mine = chains.filter((c) => c.direct.name === names[0]);
  const paths = [...new Map(mine.map((c) => [c.path.join('>'), c.path])).values()].sort((a, b) => cmp(a.join('>'), b.join('>')));
  const locked = new Map<string, string[]>();
  for (const n of new Set(paths.flat())) locked.set(n, lockedVersions(graph, n));
  return {
    name: names[0]!,
    importers: [...new Set(mine.map((c) => c.direct.importer))].sort(),
    nodes: [...new Set(mine.map((c) => c.direct.node))].sort(),
    currentVersions: [...new Set(mine.map((c) => c.direct.version))].sort(),
    specifiers: [...new Set(mine.flatMap((c) => (c.direct.specifier ? [c.direct.specifier] : [])))].sort(),
    paths,
    locked,
  };
}

/** Ecosystems without a lockfile graph (Maven): probe each direct declaration's resolved tree. Bounded. */
async function parentByProbing(input: PlanInput, metadata: ParentMetadata, readFile: TargetFileReader): Promise<ParentFound | null> {
  const manifest = input.finding.asset.location.manifestPath;
  if (!manifest || !metadata.resolveSubtree) return null;
  const text = await readFile(manifest);
  if (text === null) return null;
  let decls;
  try {
    decls = input.adapter.parseManifest(manifest, text);
  } catch {
    return null;
  }
  const directs = decls
    .filter((d) => d.direct && d.role !== 'constraint' && d.name !== input.finding.asset.name && (d.resolved ?? d.constraint))
    .sort((a, b) => cmp(a.name, b.name))
    .slice(0, 40);
  const hits: { name: string; version: string }[] = [];
  for (const d of directs) {
    const version = d.resolved ?? d.constraint;
    const tree = await metadata.resolveSubtree(d.name, version);
    if (tree?.has(input.finding.asset.name)) hits.push({ name: d.name, version });
  }
  const names = [...new Set(hits.map((h) => h.name))];
  if (names.length !== 1) {
    input.log.info('parent bump: direct dependency not identified by probing', { candidates: names.length });
    return null;
  }
  return { name: names[0]!, importers: [], nodes: [], currentVersions: hits.map((h) => h.version), specifiers: [], paths: [], locked: new Map() };
}

async function planParentBump(input: PlanInput, fix: FixCandidate, deps: WatchRemediationDeps, scheme: VersionScheme): Promise<PlannedFix> {
  const { finding, log } = input;
  const metadata = deps.metadata?.(input.adapter.key);
  if (!metadata || !input.readFile) {
    log.info('parent bump: no registry metadata or repository access configured');
    return fix;
  }
  const graph = await readGraph(finding, input.readFile);
  const found = graph ? parentFromGraph(graph, finding, log) : await parentByProbing(input, metadata, input.readFile);
  if (!found) return fix;

  const isVulnerable = affectedBy(scheme, rangesFor(input.advisory, input.adapter.key, finding.asset.name));
  const rejected: Rejection[] = [];
  const parentVersions = await input.adapter.listVersions(found.name);
  const selection = await selectParentVersion(
    {
      scheme,
      parent: { name: found.name, currentVersions: found.currentVersions },
      paths: found.paths,
      vulnerableName: finding.asset.name,
      isVulnerable,
      locked: found.locked,
      parentVersions,
      metadata: graph ? metadata : { versions: metadata.versions, ...(metadata.resolveSubtree ? { resolveSubtree: metadata.resolveSubtree.bind(metadata) } : {}) },
      ...(deps.maxCandidates ? { maxCandidates: deps.maxCandidates } : {}),
    },
    rejected,
  );
  if (!selection) {
    log.info('parent bump: no parent version removes the vulnerable package yet', { parent: found.name, tried: rejected.length });
    return fix;
  }
  const current = [...found.currentVersions].sort((a, b) => scheme.compare(a, b));
  const parent = {
    name: found.name,
    currentVersion: current[0]!,
    targetVersion: selection.version,
    bump: bumpOf(scheme, current[current.length - 1]!, selection.version),
  };
  const withinConstraint = found.specifiers.length > 0 && found.specifiers.every((s) => {
    try {
      return scheme.satisfies(selection.version, s);
    } catch {
      return false;
    }
  });
  log.info('parent bump planned', {
    parent: parent.name,
    parent_from: parent.currentVersion,
    parent_to: parent.targetVersion,
    parent_bump: parent.bump,
    strict: selection.strict,
    tried: selection.tried,
  });
  const coUpgrades = graph ? await coUpgradesFor(input, graph, found, parent.targetVersion, metadata, scheme) : [];
  if (coUpgrades.length) {
    log.info('parent bump needs co-upgrades', {
      parent: parent.name,
      parent_to: parent.targetVersion,
      co_upgrades: coUpgrades.map((c) => (c.targetVersion ? `${c.name}@${c.targetVersion}` : `${c.name} (not declared)`)).join(', '),
    });
  }
  return { ...fix, withinConstraint, parent, ...(coUpgrades.length ? { coUpgrades } : {}) };
}

/**
 * WP-64 (real PR #51): ranges the parent's target declares that the installed copy of a co-installed package does
 * not satisfy (findCoUpgrades). Co-upgrade targets skip versions any known advisory affects.
 */
async function coUpgradesFor(
  input: PlanInput, graph: DependencyGraph, found: ParentFound, targetVersion: string, metadata: ParentMetadata, scheme: VersionScheme,
): Promise<CoUpgrade[]> {
  const eco = input.adapter.key;
  const vulnerable = new Map<string, Promise<(v: string) => boolean>>();
  const checker = (name: string) => {
    let p = vulnerable.get(name);
    if (!p) {
      p = input.advisories.query({ ecosystem: eco, packageName: name }).then((advs) => {
        const ranges = advs.filter((a) => !a.withdrawn).flatMap((a) => rangesFor(a, eco, name));
        if (samePackage(name, input.finding.asset.name)) ranges.push(...rangesFor(input.advisory, eco, name));
        return affectedBy(scheme, ranges);
      });
      vulnerable.set(name, p);
    }
    return p;
  };
  return findCoUpgrades({
    scheme,
    metadata,
    parent: { name: found.name, targetVersion },
    parentImporters: found.importers,
    installed: (name) => lockedVersions(graph, name),
    declared: (name) => graph.directs.filter((d) => d.name === name).map((d) => ({ importer: d.importer, version: d.version, node: d.node })),
    ...(graph.layout === 'hoisted' ? { sharedInstance: (name: string) => hoistedInstance(graph, found.nodes, name) } : {}),
    isVulnerable: async (name, v) => (await checker(name))(v),
  });
}

/**
 * The installed instance of `name` the parent shares in a hoisted layout: the copy the parent's installed node
 * resolves today; else the top-level copy (npm `node_modules/<name>`); else the only locked copy. Undefined when
 * that is ambiguous (several copies, none hoisted at the top).
 */
function hoistedInstance(graph: DependencyGraph, parentNodes: readonly string[], name: string): string | undefined {
  const viaParent = new Set(parentNodes.flatMap((k) => (graph.nodes.get(k)?.deps ?? []).filter((d) => graph.nodes.get(d)?.name === name)));
  if (viaParent.size === 1) return [...viaParent][0];
  if (graph.nodes.has(`node_modules/${name}`)) return `node_modules/${name}`;
  const copies = [...graph.nodes.values()].filter((n) => n.name === name);
  return copies.length === 1 ? copies[0]!.key : undefined;
}

// ---------------------------------------------------------------- families

async function buildFiles(finding: Finding, readFile: TargetFileReader): Promise<BuildFile[]> {
  const manifest = finding.asset.location.manifestPath;
  if (!manifest) return [];
  const root = /(^|\/)gradle\/libs\.versions\.toml$/.test(manifest) ? manifest.slice(0, manifest.length - 'gradle/libs.versions.toml'.length) : dirOf(manifest);
  const paths = [manifest, `${root}gradle/libs.versions.toml`, `${root}build.gradle.kts`, `${root}build.gradle`, `${root}gradle.properties`, `${root}pom.xml`];
  const out: BuildFile[] = [];
  for (const p of [...new Set(paths)]) {
    const content = await readFile(p);
    if (content !== null) out.push({ path: p, content });
  }
  return out;
}

function bomVersion(files: readonly BuildFile[], bom: string): string | null {
  const [g, a] = bom.split(':') as [string, string];
  for (const f of files) {
    const gradle = new RegExp(`["']${g.replace(/\./g, '\\.')}:${a.replace(/\./g, '\\.')}:([^"'$]+)["']`).exec(f.content)?.[1];
    if (gradle) return gradle;
    const block = [...f.content.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)].map((m) => m[1]!).find((b) => b.includes(`<artifactId>${a}</artifactId>`) && b.includes(`<groupId>${g}</groupId>`));
    const v = block ? /<version>\s*([^<]+?)\s*<\/version>/.exec(block)?.[1] : undefined;
    if (v && !v.includes('${')) return v;
  }
  return null;
}

async function planFamily(input: PlanInput, fix: FixCandidate, deps: WatchRemediationDeps, scheme: VersionScheme): Promise<FixCandidate> {
  if (!input.readFile) return fix;
  const files = await buildFiles(input.finding, input.readFile);
  const family: VersionFamily | null = detectFamily(files, input.finding.asset.name);
  if (!family) return fix;
  const isVulnerable = affectedBy(scheme, rangesFor(input.advisory, input.adapter.key, input.finding.asset.name));
  const log = input.log.child({ family: family.key, members: family.members.length });

  if (family.bom) {
    const current = bomVersion(files, family.bom);
    if (!current || !deps.bomManagedVersions) {
      log.info('family: BOM-managed version, BOM bump not possible (version or BOM metadata unknown)');
      return fix;
    }
    const managed = deps.bomManagedVersions.bind(deps);
    const selection = await selectParentVersion({
      scheme,
      parent: { name: family.bom, currentVersions: [current] },
      paths: [],
      vulnerableName: input.finding.asset.name,
      isVulnerable,
      locked: new Map(),
      parentVersions: await input.adapter.listVersions(family.bom),
      metadata: { versions: (n) => input.adapter.listVersions(n), resolveSubtree: managed },
      ...(deps.maxCandidates ? { maxCandidates: deps.maxCandidates } : {}),
    });
    if (!selection) {
      log.info('family: no BOM version manages a fixed version yet');
      return fix;
    }
    log.info('family: BOM bump planned', { bom_to: selection.version });
    return { ...fix, parent: { name: family.bom, currentVersion: current, targetVersion: selection.version, bump: bumpOf(scheme, current, selection.version) } };
  }

  const memberVersions = new Map<string, PackageVersion[]>();
  for (const m of family.members.slice(0, 30)) memberVersions.set(m, await input.adapter.listVersions(m));
  const aligned = alignedTarget({ scheme, minimum: fix.targetVersion, memberVersions, isAcceptable: (v) => !isVulnerable(v) });
  if (!aligned) {
    log.info('family: no version published by every member yet; keeping the single-artifact target');
    return fix;
  }
  if (aligned === fix.targetVersion) return fix;
  log.info('family: aligned target', { from: fix.targetVersion, to: aligned });
  return { ...fix, targetVersion: aligned, bump: bumpOf(scheme, fix.currentVersion, aligned) };
}

// ---------------------------------------------------------------- relocations

async function planRelocation(input: PlanInput, deps: WatchRemediationDeps, scheme: VersionScheme): Promise<FixCandidate | null> {
  const { finding, advisory, adapter, log } = input;
  if (!finding.asset.location.direct) return null;
  let rel = knownRename(finding.asset.name);
  if (!rel && deps.relocation) {
    try {
      rel = await deps.relocation(adapter.key, finding.asset.name, finding.asset.version);
    } catch (e) {
      log.warn('relocation lookup failed', { error: e instanceof Error ? e.name : 'unknown' });
    }
  }
  if (!rel || rel.name === finding.asset.name) return null;

  const ids = new Set([advisory.id, ...advisory.aliases]);
  const related = (await input.advisories.query({ ecosystem: adapter.key, packageName: rel.name })).sort((a, b) => cmp(a.id, b.id));
  const ranges = [...rangesFor(advisory, adapter.key, rel.name), ...related.flatMap((a) => rangesFor(a, adapter.key, rel!.name))];
  const isAffected = affectedBy(scheme, ranges);
  const evidence = related.some((a) => a.id === advisory.id || a.aliases.some((x) => ids.has(x))) || rangesFor(advisory, adapter.key, rel.name).length > 0;

  const versions = (await adapter.listVersions(rel.name))
    .filter((v) => !v.yanked && scheme.isValid(v.version) && !isPrerelease(v.version))
    .map((v) => v.version)
    .sort((a, b) => scheme.compare(a, b));
  const safe = versions.filter((v) => !isAffected(v));
  const floor = rel.version ?? finding.asset.version;
  const atOrAbove = (v: string) => {
    try {
      return scheme.compare(v, floor) >= 0;
    } catch {
      return true;
    }
  };
  // With advisory data for the new artifact: the lowest safe version at or above the current one. Without it we
  // cannot verify a lower version, so take the newest release.
  const target = evidence ? (safe.find(atOrAbove) ?? safe[safe.length - 1]) : safe[safe.length - 1];
  if (!target) {
    log.info('relocation: no safe version of the new artifact', { relocation_source: rel.source });
    return null;
  }
  log.info('relocation planned', { relocation_source: rel.source, target_version: target, verified: evidence });
  const remaining = related.filter((a) => rangesFor(a, adapter.key, rel!.name).some((r) => affectedBy(scheme, [r])(target))).map((a) => a.id);
  return {
    currentVersion: finding.asset.version,
    targetVersion: target,
    // Switching artifacts is never a patch: always routed to human review by the auto-merge policy.
    bump: 'major',
    fixedVersions: [], // relocation marker: no version of the OLD artifact fixes the advisory
    remainingAdvisories: [...new Set(remaining)].sort(),
    withinConstraint: false,
    foundAt: input.now,
    parent: { name: rel.name, currentVersion: finding.asset.version, targetVersion: target, bump: 'major' },
  };
}

/** True when a FixCandidate describes a relocation (see the module comment). */
export function isRelocation(fix: FixCandidate): boolean {
  return fix.fixedVersions.length === 0 && !!fix.parent;
}

// ---------------------------------------------------------------- entry point

function schemeFor(schemes: WatchRemediationDeps['schemes'], ecosystem: Ecosystem): VersionScheme | undefined {
  if (schemes instanceof FactoryRegistry) return schemes.has(ecosystem) ? schemes.get(ecosystem) : undefined;
  return (schemes as readonly VersionScheme[]).find((s) => s.ecosystem === ecosystem);
}

export async function planRemediation(input: PlanInput, deps: WatchRemediationDeps | undefined): Promise<PlannedFix | null> {
  const scheme = deps ? schemeFor(deps.schemes, input.adapter.key) : undefined;
  if (!deps || !scheme) return input.fix;
  // Errors propagate: the activity is retried with backoff. Falling back to the plain fix would record a transitive
  // finding WITHOUT its parent for good (the watch stops at the first fix), i.e. "unsupported" again.
  if (!input.fix) return planRelocation(input, deps, scheme);
  if (!input.finding.asset.location.direct) {
    // Maven finds the direct dependency that pulls the artifact in (resolveSubtree); npm uses the lockfile graph.
    return input.adapter.key === 'maven' ? planMavenParentBump(input, input.fix, deps, scheme) : planParentBump(input, input.fix, deps, scheme);
  }
  if (input.adapter.key === 'maven') return planFamily(input, input.fix, deps, scheme);
  return input.fix;
}
