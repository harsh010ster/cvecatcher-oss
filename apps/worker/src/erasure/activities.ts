/**
 * WP-109 erasure activities. Ports are structural so this file does not import packages/platform-core/src/erasure
 * (not in the platform-core barrel yet); compose with DataRightsService and PgDisconnectedSources.
 */
import type { Clock, Logger, TenantContext, TenantId } from '@cvecatcher/contracts';
import type { DeletionSweepResult, ErasureActivities, SourceDisconnectedInput, SourceSweepResult } from './constants.js';

export interface DeletionRunner {
  runDue(limit?: number): Promise<{ status: 'completed' | 'failed' | 'skipped' }[]>;
}

export interface DisconnectedSourcesPort {
  recordDisconnect(tenantId: TenantId, c: { connectionId: string; provider: SourceDisconnectedInput['provider']; account: string; targetIds: readonly string[] }, now: string): Promise<{ deleteAfter: string }>;
  reconnected(tenantId: TenantId, provider: SourceDisconnectedInput['provider'], account: string, now: string): Promise<string[]>;
  due(until: string, limit?: number): Promise<{ tenantId: TenantId; connectionId: string; disconnectedAt: string; deleteAfter: string; warnedAt?: string }[]>;
  get(tenantId: TenantId, connectionId: string, disconnectedAt: string): Promise<{ provider: string; targetIds: string[] } | null>;
  markWarned(tenantId: TenantId, connectionId: string, disconnectedAt: string, now: string): Promise<void>;
  deleteData(tenantId: TenantId, connectionId: string, disconnectedAt: string, now: string): Promise<Record<string, number>>;
}

export interface ErasureActivitiesDeps {
  deletions: DeletionRunner;
  sources: DisconnectedSourcesPort;
  /** TargetRepository.deactivate: refreshing stops at once on disconnect. */
  targets: { deactivate?(ctx: TenantContext, targetId: string): Promise<void>; reactivate?(ctx: TenantContext, targetId: string): Promise<void> };
  notifier?: { sourceDataExpiring(i: { tenantId: TenantId; connectionId: string; provider: string; deleteAfter: string; repos: number }): Promise<number> };
  logger: Logger;
  clock?: Clock;
  region?: 'eu' | 'us';
  /** Days before deletion the warning email goes out (default 7). */
  warningDays?: number;
}

const DAY = 86_400_000;

export interface SourceLifecycle {
  /** Uninstall / connection removal: stop refreshing now (deactivate targets), delete after the retention period. */
  sourceDisconnected(input: SourceDisconnectedInput): Promise<{ deleteAfter: string }>;
  /** The same provider account connected again: deletion called off, targets reactivated where possible. */
  sourceReconnected(input: { tenantId: TenantId; provider: SourceDisconnectedInput['provider']; account: string }): Promise<{ targetIds: string[] }>;
}

export function createErasureActivities(d: ErasureActivitiesDeps): ErasureActivities & SourceLifecycle {
  const clock = d.clock ?? { now: () => new Date() };
  const log = d.logger.child({ component: 'erasure-sweep' });
  const warnMs = (d.warningDays ?? 7) * DAY;
  const ctxFor = (tenantId: TenantId): TenantContext => ({ tenantId, region: d.region ?? 'eu', logger: log.child({ tenant_id: tenantId }) });

  return {
    async erasureRunDue(): Promise<DeletionSweepResult> {
      const out = await d.deletions.runDue(50);
      const r = { completed: 0, failed: 0, skipped: 0 };
      for (const o of out) r[o.status]++;
      if (out.length) log.info('deletion sweep', r);
      return r;
    },

    async erasureSweepSources(): Promise<SourceSweepResult> {
      const now = clock.now();
      const nowIso = now.toISOString();
      const r = { warned: 0, deleted: 0, failed: 0 };
      for (const s of await d.sources.due(new Date(now.getTime() + warnMs).toISOString(), 200)) {
        try {
          if (s.deleteAfter <= nowIso) {
            // Never delete without the warning having gone out at least once (a late sweep warns first, deletes next run).
            if (!s.warnedAt && d.notifier) {
              await warn(s);
              r.warned++;
              continue;
            }
            await d.sources.deleteData(s.tenantId, s.connectionId, s.disconnectedAt, nowIso);
            r.deleted++;
          } else if (!s.warnedAt) {
            await warn(s);
            r.warned++;
          }
        } catch (e) {
          r.failed++;
          log.error('disconnected-source sweep failed', { tenant_id: s.tenantId, error: e instanceof Error ? e.name : 'unknown' });
        }
      }
      if (r.warned + r.deleted + r.failed) log.info('disconnected-source sweep', r);
      return r;

      async function warn(s: { tenantId: TenantId; connectionId: string; disconnectedAt: string; deleteAfter: string }): Promise<void> {
        const src = await d.sources.get(s.tenantId, s.connectionId, s.disconnectedAt);
        if (d.notifier && src) {
          // A late warning still gives the full warning period before deletion.
          const deleteAfter = s.deleteAfter > nowIso ? s.deleteAfter : new Date(now.getTime() + DAY).toISOString();
          await d.notifier.sourceDataExpiring({ tenantId: s.tenantId, connectionId: s.connectionId, provider: src.provider, deleteAfter, repos: src.targetIds.length });
        }
        await d.sources.markWarned(s.tenantId, s.connectionId, s.disconnectedAt, nowIso);
      }
    },

    async sourceDisconnected(input) {
      const ctx = ctxFor(input.tenantId);
      if (d.targets.deactivate) for (const id of input.targetIds) await d.targets.deactivate(ctx, id);
      const rec = await d.sources.recordDisconnect(input.tenantId, input, clock.now().toISOString());
      log.info('source disconnected; data scheduled for deletion', { tenant_id: input.tenantId, repos: input.targetIds.length, delete_after: rec.deleteAfter });
      return { deleteAfter: rec.deleteAfter };
    },

    async sourceReconnected(input) {
      const ids = await d.sources.reconnected(input.tenantId, input.provider, input.account, clock.now().toISOString());
      const ctx = ctxFor(input.tenantId);
      if (d.targets.reactivate) for (const id of ids) await d.targets.reactivate(ctx, id);
      return { targetIds: ids };
    },
  };
}
