/**
 * WatchActivities (contracts/temporal.ts) over contract interfaces only. Wired in apps/worker with the Pg finding
 * repository, the advisory store, the ecosystem adapter registry and the AI release-risk classifier;
 * tests wire the contracts fakes / buildFakeWorld.
 */
import { FactoryRegistry, FindingNotFoundError, fixReleaseStatus } from '@cvecatcher/contracts';
import type {
  ActivityContextFactory,
  Advisory,
  AdvisoryStore,
  Bump,
  Ecosystem,
  EcosystemAdapter,
  Finding,
  FindingRepository,
  FindingState,
  FixCandidate,
  GitHostRegistry,
  GitHubClient,
  PackageVersion,
  ReleaseRisk,
  ReleaseRiskClassifier,
  SbomRepository,
  TargetRepository,
  TenantContext,
  TenantId,
} from '@cvecatcher/contracts';
import type { WatchActivities, WatchedPackage } from '@cvecatcher/contracts/temporal';
import { packageKey, sortPackages } from '../workflows/package-watch-status.js';
import { planRemediation, type TargetFileReader, type WatchRemediationDeps } from '../remediation/remediate.js';
import { buildFixRecipe, type RecipeAdapterLike } from '../remediation/recipe.js';

export interface WatchActivityDeps {
  findings: FindingRepository;
  advisories: AdvisoryStore;
  ecosystems: FactoryRegistry<Ecosystem, EcosystemAdapter> | readonly EcosystemAdapter[];
  releaseRisk: ReleaseRiskClassifier;
  /** Builds the TenantContext (region, tenant-scoped logger) for an activity call; wired once in apps/worker. */
  context: ActivityContextFactory;
  /**
   * Optional: read the manifest constraint (e.g. "^4.17.0") so minimalSafeUpgrade prefers a version that fits it.
   * Without it, constraint = undefined and FixCandidate.withinConstraint is computed by the adapter as "no constraint".
   */
  manifests?: {
    targets: TargetRepository;
    github: GitHubClient;
    /** The target's own Git host. Absent = `github` for every target (apps/worker maps GitHub targets to it). */
    git?: Pick<GitHostRegistry, 'forTarget'>;
    /** Pins the read to the SBOM's source revision when available (otherwise the target's default branch). */
    sboms?: SbomRepository;
  };
  /**
   * Parent bumps for transitive findings, aligned targets for version families, relocations. Needs `manifests`
   * to read lockfiles and build files. Absent = the plain minimal safe upgrade only (pre-WP-40 behaviour).
   */
  remediation?: WatchRemediationDeps;
  /** WP-77 package-watch knobs. */
  packageWatch?: {
    /** Findings loaded per page in checkPackageFixes. Default DEFAULT_FINDINGS_PAGE_SIZE. */
    pageSize?: number;
    /** checkPackageFixes returns at most this many fixes per call (activity payload bound). Default DEFAULT_MAX_FIXES_PER_CALL. */
    maxFixesPerCall?: number;
  };
}

/** Findings per page when fanning a package check out to its findings. */
export const DEFAULT_FINDINGS_PAGE_SIZE = 200;
/** Bound on fixes returned by one checkPackageFixes call (~300 B each: well under Temporal's 2 MB payload limit). */
export const DEFAULT_MAX_FIXES_PER_CALL = 500;

/**
 * WP-77 (not in the contract yet): keyset-paged findWatching. PgFindingRepository implements it; without it
 * checkPackageFixes falls back to findWatching (whole list in memory).
 */
export interface PagedWatchingFinder {
  findWatchingPage(
    ctx: TenantContext,
    q: { ecosystem: Ecosystem; packageName: string; states?: FindingState[] },
    opts?: { limit?: number; cursor?: string },
  ): Promise<{ items: Finding[]; cursor: string | null }>;
}

/**
 * A view of `adapter` whose listVersions is memoized per package name. Adapters call `this.listVersions` from
 * minimalSafeUpgrade, so methods invoked on the view (prototype = adapter, `this` = view) hit the memo too.
 */
export function memoizeListVersions(adapter: EcosystemAdapter): EcosystemAdapter {
  const memo = new Map<string, Promise<PackageVersion[]>>();
  const view = Object.create(adapter) as EcosystemAdapter;
  view.listVersions = (name: string) => {
    let p = memo.get(name);
    if (!p) {
      p = adapter.listVersions.call(view, name);
      p.catch(() => memo.delete(name));
      memo.set(name, p);
    }
    // Callers may mutate the list (sort/filter in place): hand each one its own copy.
    return p.then((vs) => vs.map((v) => ({ ...v })));
  };
  return view;
}

/** Never unlocks auto-merge: confidence 0, source "none" (same shape as ai's noAiReleaseRisk). */
export function fallbackReleaseRisk(bump: Bump): ReleaseRisk {
  return { breaking: bump === 'major', areas: [], confidence: 0, source: 'none' };
}

const errName = (e: unknown) => (e instanceof Error ? e.name : 'unknown');

export function createWatchActivities(deps: WatchActivityDeps): WatchActivities {
  function adapterFor(ecosystem: Ecosystem | undefined): EcosystemAdapter | null {
    if (!ecosystem) return null;
    if (deps.ecosystems instanceof FactoryRegistry) return deps.ecosystems.has(ecosystem) ? deps.ecosystems.get(ecosystem) : null;
    return (deps.ecosystems as readonly EcosystemAdapter[]).find((a) => a.key === ecosystem) ?? null;
  }

  async function requireFinding(ctx: TenantContext, findingId: string): Promise<Finding> {
    const f = await deps.findings.get(ctx, findingId);
    if (!f) throw new FindingNotFoundError(findingId);
    if (f.tenantId !== ctx.tenantId) throw new Error('finding belongs to a different tenant');
    return f;
  }

  /** The finding's advisory, following alias merges (the canonical record may have a different id by now). */
  async function advisoryFor(finding: Finding): Promise<Advisory | null> {
    const direct = await deps.advisories.get(finding.advisoryId);
    if (direct) return direct;
    for (const alias of [finding.advisoryId, ...finding.aliases].sort()) {
      const a = await deps.advisories.findByAlias(alias);
      if (a) return a;
    }
    return null;
  }

  /**
   * Reads files of the finding's repo at the scanned revision (cached per call); undefined without `manifests`.
   * `known` = the manifest paths of the latest SBOM: files that exist, without a read.
   */
  async function fileReader(ctx: TenantContext, finding: Finding): Promise<(TargetFileReader & { known?: ReadonlySet<string> }) | undefined> {
    const m = deps.manifests;
    if (!m) return undefined;
    const target = await m.targets.get(ctx, finding.asset.location.targetId);
    if (!target || target.kind !== 'repo') return undefined;
    const sbom = m.sboms ? await m.sboms.latest(ctx, target.id) : null;
    const ref = sbom?.sourceRevision ?? target.defaultBranch;
    const cache = new Map<string, Promise<string | null>>();
    const reader = (path: string) => {
      let p = cache.get(path);
      if (!p) {
        // Resolved per read, inside the caller's try: a host without a client or connection only loses the constraint.
        p = Promise.resolve().then(() => (m.git ? m.git.forTarget(target) : m.github).readFile(ctx, target.ref, path, ref));
        cache.set(path, p);
      }
      return p;
    };
    const known = sbom ? new Set(sbom.components.flatMap((a) => (a.location.manifestPath ? [a.location.manifestPath] : []))) : undefined;
    return Object.assign(reader, known ? { known } : {});
  }

  async function constraintFor(ctx: TenantContext, finding: Finding, adapter: EcosystemAdapter, read: TargetFileReader | undefined): Promise<string | undefined> {
    const manifestPath = finding.asset.location.manifestPath;
    if (!read || !manifestPath || !finding.asset.location.direct) return undefined;
    try {
      const content = await read(manifestPath);
      if (content === null) return undefined;
      const decl = adapter
        .parseManifest(manifestPath, content)
        .filter((d) => d.direct && d.name === finding.asset.name && d.constraint)
        .sort((a, b) => (a.constraint < b.constraint ? -1 : a.constraint > b.constraint ? 1 : 0))[0];
      return decl?.constraint;
    } catch (e) {
      // Constraint is an optimisation: never fail the check over it. No manifest content in logs.
      ctx.logger.warn('could not read manifest constraint', { manifest_path: manifestPath, error: errName(e) });
      return undefined;
    }
  }

  /** Per-call caches shared by every finding checked in one activity call (one package: same advisories, same registry). */
  interface FixEnv {
    advisoryById: Map<string, Promise<Advisory | null>>;
    othersByPackage: Map<string, Promise<Advisory[]>>;
    /** Adapter to use (checkPackageFixes passes a listVersions-memoizing view). */
    adapter?: EcosystemAdapter | null;
  }
  const newEnv = (adapter?: EcosystemAdapter | null): FixEnv => ({ advisoryById: new Map(), othersByPackage: new Map(), ...(adapter !== undefined ? { adapter } : {}) });

  function cachedAdvisoryFor(env: FixEnv, finding: Finding): Promise<Advisory | null> {
    const key = [finding.advisoryId, ...[...finding.aliases].sort()].join('\u0000');
    let p = env.advisoryById.get(key);
    if (!p) {
      p = advisoryFor(finding);
      env.advisoryById.set(key, p);
    }
    return p;
  }

  function othersFor(env: FixEnv, ecosystem: Ecosystem, packageName: string): Promise<Advisory[]> {
    const key = `${ecosystem}\u0000${packageName}`;
    let p = env.othersByPackage.get(key);
    if (!p) {
      p = deps.advisories.query({ ecosystem, packageName });
      env.othersByPackage.set(key, p);
    }
    return p;
  }

  /**
   * The fix selection for one finding (minimalSafeUpgrade + planRemediation incl. parent bumps, relocations and the
   * "affected, no fix" lane). Shared by checkFixAvailability (one finding) and checkPackageFixes (every finding on a package).
   */
  async function fixFor(ctx: TenantContext, finding: Finding, at: string, env: FixEnv): Promise<FixCandidate | null> {
    const findingId = finding.id;
    const log = ctx.logger.child({ finding_id: findingId, ecosystem: finding.asset.ecosystem ?? null });

    // Owner decision (item 3): a finding whose advisory has no released fix goes to the "affected, no fix" lane,
    // recorded on the finding (once, when it changes) so reports, VEX and notifications can tell it from work to do.
    const recordFixStatus = async (adv: Advisory): Promise<void> => {
      const status = fixReleaseStatus(adv, finding.asset);
      if (!status || finding.fixStatus === status) return;
      await deps.findings.upsert(ctx, { ...finding, fixStatus: status, updatedAt: at });
      log.info(status === 'not-released' ? 'no fix released yet: affected, no-fix lane' : 'a fix is released upstream', { advisory_id: adv.id, fix_status: status });
    };
    const adapter = env.adapter !== undefined ? env.adapter : adapterFor(finding.asset.ecosystem);
    if (!adapter) {
      // OS packages (deb/apk/rpm) have no registry adapter: their fix is a base-image update. Still classify them.
      const adv = await cachedAdvisoryFor(env, finding);
      if (adv) await recordFixStatus(adv);
      log.info('no ecosystem adapter for asset; no fix can be computed');
      return null;
    }
    const ecosystem = adapter.key;
    const advisory = await cachedAdvisoryFor(env, finding);
    if (!advisory) {
      log.warn('advisory not found', { advisory_id: finding.advisoryId });
      return null;
    }
    const others = (await othersFor(env, ecosystem, finding.asset.name))
      // A withdrawn advisory affects nothing (dogfood woocommerce: uuid fix target blocked by a withdrawn GHSA).
      .filter((a) => a.id !== advisory.id && !a.withdrawn)
      .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    let read: (TargetFileReader & { known?: ReadonlySet<string> }) | undefined;
    try {
      read = await fileReader(ctx, finding);
    } catch (e) {
      log.warn('repository access unavailable', { error: errName(e) });
    }
    const constraint = await constraintFor(ctx, finding, adapter, read);

    const plain = await adapter.minimalSafeUpgrade({
      packageName: finding.asset.name,
      currentVersion: finding.asset.version,
      advisory,
      otherAdvisories: others,
      now: at,
      ...(constraint ? { constraint } : {}),
    });
    const fix = await planRemediation(
      { finding, advisory, adapter, advisories: deps.advisories, fix: plain, now: at, log, ...(read ? { readFile: read } : {}) },
      deps.remediation,
    );
    if (!fix) {
      await recordFixStatus(advisory);
      log.info('no fix released yet', { advisory_id: advisory.id });
      return null;
    }
    const chosen: FixCandidate = { ...fix, remainingAdvisories: [...new Set(fix.remainingAdvisories)].sort(), foundAt: fix.foundAt || at };
    // How to apply it (file, line, command, files that change). A recipe is a presentation aid: never fail over it.
    let recipe;
    try {
      recipe = await buildFixRecipe({ asset: finding.asset, fix: chosen, adapter: adapter as EcosystemAdapter & RecipeAdapterLike, ...(read ? { read } : {}), ...(read?.known ? { files: read.known } : {}) });
    } catch (e) {
      log.warn('fix recipe could not be built', { error: errName(e) });
    }
    const result: FixCandidate = recipe ? { ...chosen, recipe } : chosen;
    log.info('fix available', {
      advisory_id: advisory.id,
      current_version: result.currentVersion,
      target_version: result.targetVersion,
      bump: result.bump,
      remaining_advisories: result.remainingAdvisories.length,
      within_constraint: result.withinConstraint,
      ...(result.parent ? { parent: result.parent.name, parent_target_version: result.parent.targetVersion } : {}),
      ...(result.recipe ? { recipe_kind: result.recipe.kind } : {}),
    });
    return result;
  }

  /** AFFECTED findings on a package, page by page (bounded memory with a paging store; whole list with the fakes). */
  async function* affectedOn(ctx: TenantContext, pkg: WatchedPackage): AsyncGenerator<Finding[]> {
    const pageSize = Math.max(1, Math.trunc(deps.packageWatch?.pageSize ?? DEFAULT_FINDINGS_PAGE_SIZE));
    const paged = deps.findings as FindingRepository & Partial<PagedWatchingFinder>;
    if (typeof paged.findWatchingPage === 'function') {
      let cursor: string | undefined;
      for (;;) {
        const page = await paged.findWatchingPage(ctx, { ecosystem: pkg.ecosystem, packageName: pkg.packageName, states: ['AFFECTED'] }, { limit: pageSize, ...(cursor ? { cursor } : {}) });
        if (page.items.length) yield page.items;
        if (!page.cursor) return;
        cursor = page.cursor;
      }
    }
    // TODO(contract-change): FindingRepository.findWatching has no paging; stores without findWatchingPage load all at once.
    const all = (await deps.findings.findWatching(ctx, { ecosystem: pkg.ecosystem, packageName: pkg.packageName })).filter((f) => f.state === 'AFFECTED');
    for (let i = 0; i < all.length; i += pageSize) yield all.slice(i, i + pageSize);
  }

  return {
    async checkFixAvailability(tenantId: TenantId, findingId: string, at: string): Promise<FixCandidate | null> {
      const ctx = await deps.context(tenantId);
      const finding = await requireFinding(ctx, findingId);
      return fixFor(ctx, finding, at, newEnv());
    },

    async watchedPackages(tenantId: TenantId): Promise<WatchedPackage[]> {
      const ctx = await deps.context(tenantId);
      if (typeof deps.findings.watchedPackages === 'function') {
        const rows = await deps.findings.watchedPackages(ctx);
        return sortPackages(rows.map((r) => ({ ecosystem: r.ecosystem, packageName: r.packageName })));
      }
      // TODO(contract-change): watchedPackages is optional in FindingRepository; derive it from AFFECTED pages meanwhile.
      const seen = new Map<string, WatchedPackage>();
      let cursor: string | undefined;
      for (;;) {
        const page = await deps.findings.listByState(ctx, ['AFFECTED'], { limit: 1000, ...(cursor ? { cursor } : {}) });
        for (const f of page.items) {
          if (!f.asset.ecosystem) continue;
          seen.set(packageKey({ ecosystem: f.asset.ecosystem, packageName: f.asset.name }), { ecosystem: f.asset.ecosystem, packageName: f.asset.name });
        }
        if (!page.cursor) break;
        cursor = page.cursor;
      }
      return sortPackages([...seen.values()]);
    },

    async checkPackageFixes(tenantId: TenantId, pkg: WatchedPackage, at: string): Promise<{ findingId: string; fix: FixCandidate }[]> {
      const ctx = await deps.context(tenantId);
      const log = ctx.logger.child({ ecosystem: pkg.ecosystem });
      const max = Math.max(1, Math.trunc(deps.packageWatch?.maxFixesPerCall ?? DEFAULT_MAX_FIXES_PER_CALL));
      const base = adapterFor(pkg.ecosystem);
      // ONE registry lookup per package and call: every finding on it (and parent/relocation lookups) shares it.
      const env = newEnv(base ? memoizeListVersions(base) : null);
      const out: { findingId: string; fix: FixCandidate }[] = [];
      let checked = 0;
      pages: for await (const page of affectedOn(ctx, pkg)) {
        for (const finding of page) {
          if (finding.tenantId !== ctx.tenantId) continue;
          checked++;
          const fix = await fixFor(ctx, finding, at, env);
          if (fix) out.push({ findingId: finding.id, fix });
          // Bounded result (activity payload): the rest stay AFFECTED and are picked up by the next round.
          if (out.length >= max) break pages;
        }
      }
      out.sort((a, b) => (a.findingId < b.findingId ? -1 : a.findingId > b.findingId ? 1 : 0));
      log.info('package checked', { findings_checked: checked, fixes_found: out.length, truncated: out.length >= max });
      return out;
    },

    async classifyReleaseRisk(tenantId: TenantId, findingId: string, fix: FixCandidate): Promise<ReleaseRisk> {
      const ctx = await deps.context(tenantId);
      const finding = await requireFinding(ctx, findingId);
      // A parent bump (or relocation) changes the PARENT: its release notes and bump are what can break us.
      const change = fix.parent
        ? { packageName: fix.parent.name, from: fix.parent.currentVersion, to: fix.parent.targetVersion, bump: fix.parent.bump }
        : { packageName: finding.asset.name, from: fix.currentVersion, to: fix.targetVersion, bump: fix.bump };
      const log = ctx.logger.child({ finding_id: findingId, from: change.from, to: change.to });
      const adapter = adapterFor(finding.asset.ecosystem);

      let notes = '';
      if (adapter) {
        try {
          notes = await adapter.releaseNotes(change.packageName, change.from, change.to);
        } catch (e) {
          log.warn('release notes unavailable; classifying without them', { error: errName(e) });
        }
      }
      try {
        return await deps.releaseRisk.classify(ctx, {
          packageName: change.packageName,
          from: change.from,
          to: change.to,
          notes,
          bump: change.bump,
          ...(adapter ? { ecosystem: adapter.key } : {}),
        });
      } catch (e) {
        // A failing classifier must not stall the watch: fall back to a result that never unlocks auto-merge.
        log.warn('release-risk classifier failed; using conservative fallback', { error: errName(e) });
        return fallbackReleaseRisk(change.bump);
      }
    },
  };
}
