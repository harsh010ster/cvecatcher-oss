/**
 * InventoryActivities (temporal.ts) over the inventory interfaces. Wired in apps/worker with the Pg repositories,
 * the registered InventorySources and the Dependency-Track client; tests wire the contracts fakes.
 */
import { classifyScanError } from './scan-failure-causes.js';
import { DEFAULT_RETENTION, FactoryRegistry } from '@cvecatcher/contracts';
import type {
  Clock,
  DependencyTrackClient,
  InventoryDeltaRepository,
  InventorySource,
  InventorySourceKey,
  Logger,
  Sbom,
  SbomRepository,
  Target,
  TargetRepository,
  TenantContext,
  TenantId,
  TenantRepository,
} from '@cvecatcher/contracts';
import type { InventoryActivities } from '@cvecatcher/contracts/temporal';
import { cmp, componentSetHash } from './cyclonedx.js';
import { diffInventory } from './delta.js';
import type { SbomLookup } from './store.js';
import { assertPackageLimit, scanFailureReason, SCAN_LIMIT_ERRORS } from './scan-limits.js';
import { createProgressReporter, type InventoryProgressEvent, type RepoScanSettingsStore, type ScanProgressStore } from './scan-state.js';
import type { RepoScanOptions } from './sources.js';

// contracts v0.6: the delta API is exported through this module because the package barrel is shared.
export * from './delta.js';
export * from './delta-store.js';

/** InventoryDeltaRepository plus the optional retention hook PgInventoryDeltaRepository provides. */
export type InventoryDeltaStore = InventoryDeltaRepository & { prune?(ctx: TenantContext, keep: number): Promise<number> };

export class InventoryNotFoundError extends Error {
  constructor(what: string) {
    super(`${what} not found`);
    this.name = 'InventoryNotFoundError';
  }
}

export interface InventoryActivityDeps {
  tenants: TenantRepository;
  targets: TargetRepository;
  /** PgSbomRepository also implements SbomLookup; with a plain SbomRepository, lookups by id scan each target's latest SBOM. */
  sboms: SbomRepository;
  sources: FactoryRegistry<InventorySourceKey, InventorySource> | readonly InventorySource[];
  dependencyTrack: DependencyTrackClient;
  logger: Logger;
  /**
   * contracts v0.6: where each run's InventoryDelta is stored. When set, generateAndStoreSbom computes and stores the
   * delta of every changed SBOM and returns its `deltaId`; when absent, no delta is computed (detect re-matches the
   * whole target, as before).
   */
  deltas?: InventoryDeltaStore;
  /** Where the scan tracker reads progress (fetching, reading N of M files, matching P packages, failed). */
  progress?: ScanProgressStore;
  /** Per-repository scan settings (includeTestFixtures). Absent = the source's defaults. */
  settings?: RepoScanSettingsStore;
  /**
   * Temporal activity heartbeat (apps/worker: Context.current().heartbeat). Called with each progress event and
   * every `heartbeatIntervalMs` while an SBOM is generated, so a dead or out-of-memory worker is noticed within the
   * activity's heartbeatTimeout instead of its 30-minute start-to-close timeout.
   */
  heartbeat?: (details: InventoryProgressEvent | { phase: 'alive' }) => void;
  heartbeatIntervalMs?: number;
  /**
   * Package limit per scan. A number, or per workspace (hosted: the plan's WorkspaceLimits.packagesPerScan; null =
   * no limit). Absent = no limit.
   */
  maxPackages?: number | ((tenantId: TenantId) => Promise<number | null>);
  /** Timestamps of progress rows. Default: system time. */
  clock?: Clock;
}

const SYSTEM_CLOCK: Clock = { now: () => new Date() };

export function createInventoryActivities(deps: InventoryActivityDeps): InventoryActivities {
  const sources = (): InventorySource[] => (deps.sources instanceof FactoryRegistry ? deps.sources.list() : [...deps.sources]);

  async function context(tenantId: TenantId): Promise<{ ctx: TenantContext; sbomVersionsKept: number }> {
    if (!tenantId) throw new Error('tenantId required');
    const tenant = await deps.tenants.get(tenantId);
    if (!tenant) throw new InventoryNotFoundError(`tenant ${tenantId}`);
    return {
      ctx: { tenantId, region: tenant.region, logger: deps.logger.child({ tenant_id: tenantId }) },
      sbomVersionsKept: tenant.retention?.sbomVersionsKept ?? DEFAULT_RETENTION.sbomVersionsKept,
    };
  }

  async function requireTarget(ctx: TenantContext, targetId: string): Promise<Target> {
    const target = await deps.targets.get(ctx, targetId);
    if (!target) throw new InventoryNotFoundError(`target ${targetId}`);
    return target;
  }

  async function sbomById(ctx: TenantContext, sbomId: string): Promise<Sbom | null> {
    return deps.sboms.get(ctx, sbomId);
  }

  return {
    async listTargets(tenantId, targetIds) {
      const { ctx } = await context(tenantId);
      const all = await deps.targets.list(ctx);
      const wanted = new Set(targetIds);
      return all.filter((t) => wanted.size === 0 || wanted.has(t.id)).sort((a, b) => cmp(a.id, b.id));
    },

    async generateAndStoreSbom(tenantId, targetId) {
      const { ctx, sbomVersionsKept } = await context(tenantId);
      const target = await requireTarget(ctx, targetId);
      const source = sources().find((s) => s.supports(target));
      if (!source) throw new InventoryNotFoundError(`inventory source for target kind ${target.kind}`);

      // contracts v0.6: the source may reuse `previous` (same dependency fingerprint) instead of building a new SBOM.
      const previous = await deps.sboms.latest(ctx, targetId);
      // Progress for the tracker, heartbeats, the repository's fixture setting, the package limit.
      const reporter = createProgressReporter({
        ...(deps.progress ? { store: deps.progress } : {}), ctx, targetId, clock: deps.clock ?? SYSTEM_CLOCK,
        ...(deps.heartbeat ? { heartbeat: deps.heartbeat } : {}),
      });
      const beat = deps.heartbeat;
      const alive = beat ? setInterval(() => { try { beat({ phase: 'alive' }); } catch { /* outside an activity */ } }, deps.heartbeatIntervalMs ?? 20_000) : undefined;
      (alive as { unref?: () => void } | undefined)?.unref?.();
      let sbom: Sbom;
      try {
        // A settings store that cannot be read (e.g. its table is not migrated yet) means the defaults, never a failed scan.
        const settings = deps.settings
          ? await deps.settings.get(ctx, targetId).catch((e: unknown) => {
            ctx.logger.warn('repository scan settings not read; defaults used', { target_id: targetId, error: e instanceof Error ? e.name : 'unknown' });
            return undefined;
          })
          : undefined;
        const scanOpts: RepoScanOptions = {
          previous, progress: reporter.listener, ...(settings ? { includeTestFixtures: settings.includeTestFixtures } : {}),
        };
        sbom = await source.generateSbom(ctx, target, scanOpts);
        if (sbom.tenantId !== tenantId || sbom.targetId !== targetId) throw new Error(`${source.key} returned an SBOM for another target`);
        const limit = typeof deps.maxPackages === 'function' ? await deps.maxPackages(tenantId) : deps.maxPackages;
        if (limit !== undefined && limit !== null) assertPackageLimit(sbom.components.length, limit);
      } catch (e) {
        // A limit is final (not retried): say so now. Other errors are retried; the workflow records a final failure.
        if (e instanceof Error && (SCAN_LIMIT_ERRORS as readonly string[]).includes(e.name)) {
          ctx.logger.warn('scan stopped by a limit', { target_id: targetId, error: e.name });
          await reporter.put({ stage: 'failed', reason: scanFailureReason(e) });
        } else {
          // A cause we can name (GitHub access lost, repository gone, rate limited, too large) is stored now, so
          // the workflow's final record (which only knows "stopped") keeps it; a retry overwrites it with its progress.
          const c = classifyScanError(e);
          ctx.logger.warn('scan attempt failed', { target_id: targetId, cause: c.cause, error: e instanceof Error ? e.name : 'unknown' });
          if (c.cause !== 'internal') await reporter.put({ stage: 'failed', reason: c.reason });
        }
        throw e;
      } finally {
        if (alive) clearInterval(alive);
        await reporter.flush();
      }
      const packages = sbom.components.length;

      const sameGaps = (a: Sbom, b: Sbom) => JSON.stringify(a.coverageGaps ?? []) === JSON.stringify(b.coverageGaps ?? []);
      const sameInventory = previous !== null && sbom.id !== previous.id
        && componentSetHash(previous.components) === componentSetHash(sbom.components) && sameGaps(previous, sbom);
      if (previous && (sbom.id === previous.id || (sameInventory && sbom.dependencyFingerprint === previous.dependencyFingerprint))) {
        // Same inventory: keep the existing SBOM (no new version, no delta, no retention churn, nothing for detect to re-match).
        ctx.logger.info('sbom unchanged', { target_id: targetId, sbom_id: previous.id, source: source.key, reused: sbom.id === previous.id });
        // Nothing for detect to re-match: this scan is finished.
        await reporter.put({ stage: 'done', packages });
        await reporter.flush();
        return { sbomId: previous.id, changed: false };
      }
      if (previous && sameInventory) {
        // Same components and gaps, new inputs (e.g. a lockfile edited without a package change): store it so the next
        // run's fingerprint matches, but there is nothing for detect to re-match.
        await deps.sboms.put(ctx, sbom);
        await deps.sboms.prune(ctx, Math.max(1, sbomVersionsKept));
        ctx.logger.info('sbom inputs changed, inventory unchanged', { target_id: targetId, sbom_id: sbom.id, source: source.key });
        await reporter.put({ stage: 'done', packages });
        await reporter.flush();
        return { sbomId: sbom.id, changed: false };
      }

      const keep = Math.max(1, sbomVersionsKept);
      await deps.sboms.put(ctx, sbom);
      // Detect matches it next (its scan check record marks the scan done: products/detect recordCheck).
      await reporter.put({ stage: 'matching', packages });
      await reporter.flush();
      const pruned = await deps.sboms.prune(ctx, keep);
      if (!deps.deltas) {
        ctx.logger.info('sbom stored', { target_id: targetId, sbom_id: sbom.id, source: source.key, components: sbom.components.length, pruned });
        return { sbomId: sbom.id, changed: true };
      }

      const delta = diffInventory(previous, sbom);
      await deps.deltas.put(ctx, delta);
      const prunedDeltas = deps.deltas.prune ? await deps.deltas.prune(ctx, keep) : 0;
      ctx.logger.info('sbom stored', {
        target_id: targetId, sbom_id: sbom.id, source: source.key, components: sbom.components.length, pruned,
        delta_id: delta.id, added: delta.added.length, removed: delta.removed.length, changed: delta.changed.length, pruned_deltas: prunedDeltas,
      });
      return { sbomId: sbom.id, changed: true, deltaId: delta.id };
    },

    async uploadSbomToDependencyTrack(tenantId, sbomId) {
      const { ctx } = await context(tenantId);
      const sbom = await sbomById(ctx, sbomId);
      if (!sbom) throw new InventoryNotFoundError(`sbom ${sbomId}`);
      const target = await requireTarget(ctx, sbom.targetId);
      await deps.dependencyTrack.uploadSbom(ctx, target, sbom);
    },

    async latestSbom(tenantId, targetId) {
      const { ctx } = await context(tenantId);
      return deps.sboms.latest(ctx, targetId);
    },

    async assetPresent(tenantId, targetId, assetId) {
      const { ctx } = await context(tenantId);
      const sbom = await deps.sboms.latest(ctx, targetId);
      // Without an SBOM we cannot prove the asset is gone; never report "absent" (that would close findings as FIXED).
      if (!sbom) throw new InventoryNotFoundError(`sbom for target ${targetId}`);
      return { sbomId: sbom.id, present: sbom.components.some((c) => c.id === assetId) };
    },
  };
}
