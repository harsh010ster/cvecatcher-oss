/**
 * WP-77 hand-over: running fixWatchWorkflow executions (one per AFFECTED finding, pre-WP-77) move to the tenant's
 * package-watch daemon without losing a fix:
 *   for each running fix-watch (Temporal visibility), in batches:
 *     finding still AFFECTED, has an ecosystem, no fix yet  -> the daemon watches its package:
 *       1. signal the daemon packagesReleased with the batch's packages (checked promptly, before anything is cancelled)
 *       2. cancel the fix-watch
 *       3. nudge the finding's lifecycle with `reobserved` (same priority): its patched code path completes it
 *     anything else (FIX_AVAILABLE about to finish, OS package without registry, finding gone) -> left running.
 * Idempotent: a second run finds no fix-watches to cancel; cancel/signal of a closed workflow counts as "gone".
 * Nothing is done unless the daemon is running.
 */
import type { ActivityContextFactory, Ecosystem, FindingRepository, TenantId } from '@cvecatcher/contracts';
import { workflowIds } from '@cvecatcher/contracts';
import { signals, WORKFLOWS, type WatchedPackage } from '@cvecatcher/contracts/temporal';
import { packageKey, sortPackages, type HandoverResult, type PackageWatchHandoverActivities } from '../workflows/package-watch-status.js';

/** The slice of Temporal the hand-over needs, per tenant namespace. */
export interface FixWatchDirectory {
  /** Workflow ids of RUNNING fixWatchWorkflow executions of the tenant (streamed). */
  runningFixWatches(tenantId: TenantId): AsyncIterable<string>;
  isRunning(tenantId: TenantId, workflowId: string): Promise<boolean>;
  cancel(tenantId: TenantId, workflowId: string): Promise<'cancelled' | 'not_found'>;
  signal(tenantId: TenantId, workflowId: string, signalName: string, arg: unknown): Promise<'delivered' | 'not_found'>;
}

export interface HandoverDeps {
  findings: FindingRepository;
  context: ActivityContextFactory;
  temporal: FixWatchDirectory;
  /** Fix-watches handled per batch (one daemon signal per batch). Default 100. */
  batchSize?: number;
  /** Activity heartbeat (Context.current().heartbeat in apps/worker). */
  heartbeat?: (details?: unknown) => void;
}

const FIXWATCH_PREFIX = workflowIds.fixWatch('');

export function createPackageWatchHandoverActivities(deps: HandoverDeps): PackageWatchHandoverActivities {
  return {
    async handOverFixWatches(tenantId: TenantId, _at: string): Promise<HandoverResult> {
      const ctx = await deps.context(tenantId);
      const out: HandoverResult = { daemonRunning: false, cancelled: 0, kept: 0, gone: 0, packagesSignalled: 0 };
      const daemonId = workflowIds.packageWatch(tenantId);
      if (!(await deps.temporal.isRunning(tenantId, daemonId))) {
        ctx.logger.warn('package-watch daemon not running; fix-watches left in place');
        return out;
      }
      out.daemonRunning = true;
      const size = Math.max(1, Math.trunc(deps.batchSize ?? 100));
      const signalled = new Set<string>();

      const flush = async (batch: string[]) => {
        const handOver: { workflowId: string; findingId: string; pkg: WatchedPackage; priority: unknown }[] = [];
        for (const workflowId of batch) {
          const findingId = workflowId.slice(FIXWATCH_PREFIX.length);
          const f = await deps.findings.get(ctx, findingId);
          const eco: Ecosystem | undefined = f?.asset.ecosystem;
          if (!f || f.tenantId !== tenantId || f.state !== 'AFFECTED' || f.fix || !eco) {
            out.kept++;
            continue;
          }
          handOver.push({ workflowId, findingId, pkg: { ecosystem: eco, packageName: f.asset.name }, priority: f.priority });
        }
        if (!handOver.length) return;
        const fresh = sortPackages(handOver.map((h) => h.pkg)).filter((p) => !signalled.has(packageKey(p)));
        if (fresh.length) {
          // The daemon must know the packages before their fix-watches go away; it checks them first.
          if ((await deps.temporal.signal(tenantId, daemonId, signals.packagesReleased.name, { packages: fresh })) !== 'delivered') {
            throw new Error('package-watch daemon stopped during hand-over'); // retried by the workflow; nothing cancelled yet
          }
          for (const p of fresh) signalled.add(packageKey(p));
          out.packagesSignalled += fresh.length;
        }
        for (const h of handOver) {
          if ((await deps.temporal.cancel(tenantId, h.workflowId)) === 'not_found') {
            out.gone++;
            continue;
          }
          out.cancelled++;
          // Wake the parent lifecycle (waiting on the cancelled child) so it completes now instead of on its next re-check.
          await deps.temporal.signal(tenantId, workflowIds.lifecycle(h.findingId), signals.reobserved.name, { priority: h.priority });
        }
        deps.heartbeat?.({ cancelled: out.cancelled });
      };

      let batch: string[] = [];
      for await (const workflowId of deps.temporal.runningFixWatches(tenantId)) {
        if (!workflowId.startsWith(FIXWATCH_PREFIX)) continue;
        batch.push(workflowId);
        if (batch.length >= size) {
          await flush(batch);
          batch = [];
        }
      }
      if (batch.length) await flush(batch);
      ctx.logger.info('fix-watch hand-over done', { ...out });
      return out;
    },
  };
}

/** Structural subset of @temporalio/client's Client used by temporalFixWatchDirectory (no client dependency here). */
export interface TemporalClientLike {
  workflow: {
    list(opts: { query: string }): AsyncIterable<{ workflowId: string }>;
    getHandle(workflowId: string): {
      describe(): Promise<{ status: { name: string } }>;
      cancel(): Promise<unknown>;
      signal(name: string, arg: unknown): Promise<void>;
    };
  };
}

const notFound = (e: unknown) => e instanceof Error && e.name === 'WorkflowNotFoundError';

/** FixWatchDirectory over the tenant's Temporal client (namespace per tenant; `clientFor` as in apps/webhook-bridge). */
export function temporalFixWatchDirectory(clientFor: (tenantId: TenantId) => Promise<TemporalClientLike>): FixWatchDirectory {
  return {
    async *runningFixWatches(tenantId) {
      const client = await clientFor(tenantId);
      for await (const wf of client.workflow.list({ query: `WorkflowType = '${WORKFLOWS.fixWatch}' AND ExecutionStatus = 'Running'` })) yield wf.workflowId;
    },
    async isRunning(tenantId, workflowId) {
      try {
        return (await (await clientFor(tenantId)).workflow.getHandle(workflowId).describe()).status.name === 'RUNNING';
      } catch (e) {
        if (notFound(e)) return false;
        throw e;
      }
    },
    async cancel(tenantId, workflowId) {
      const h = (await clientFor(tenantId)).workflow.getHandle(workflowId);
      try {
        if ((await h.describe()).status.name !== 'RUNNING') return 'not_found';
        await h.cancel();
        return 'cancelled';
      } catch (e) {
        if (notFound(e)) return 'not_found';
        throw e;
      }
    },
    async signal(tenantId, workflowId, signalName, arg) {
      try {
        await (await clientFor(tenantId)).workflow.getHandle(workflowId).signal(signalName, arg);
        return 'delivered';
      } catch (e) {
        if (notFound(e)) return 'not_found';
        throw e;
      }
    },
  };
}
